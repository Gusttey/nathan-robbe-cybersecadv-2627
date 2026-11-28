using System.Text.Json;
using OpenFga.Sdk.Client;
using OpenFga.Sdk.Client.Model;
using OpenFga.Sdk.Configuration;
using OpenFga.Sdk.Exceptions;
using OpenFga.Sdk.Model;

namespace Unbreakable.Authz;

// De enige plek waar de API met de PDP (OpenFGA) praat.
// Hier staan geen regels: de API vraagt enkel "mag dit?" of "welke berichten mag ik?".
// Wat mag, staat in het autorisatiemodel in OpenFGA (zie authz/model.fga).
public class Authorizer
{
    public const string CanRead = "can_read";
    public const string CanDelete = "can_delete";

    private readonly OpenFgaClient _client;
    private readonly string _storeName;
    private readonly ILogger<Authorizer> _logger;

    public Authorizer(IConfiguration configuration, ILogger<Authorizer> logger)
    {
        _logger = logger;
        _storeName = configuration["OpenFga:StoreName"] ?? "unbreakable";

        var config = new ClientConfiguration
        {
            ApiUrl = configuration["OpenFga:ApiUrl"] ?? "http://openfga:8080",
        };

        var token = configuration["OpenFga:ApiToken"];
        if (!string.IsNullOrEmpty(token))
        {
            config.Credentials = new Credentials
            {
                Method = CredentialsMethod.ApiToken,
                Config = new CredentialsConfig { ApiToken = token },
            };
        }

        _client = new OpenFgaClient(config);
    }

    // Zoekt de store op (of maakt ze aan) en zorgt dat het model uit authz/model.fga erin staat.
    public async Task InitializeAsync(CancellationToken cancellationToken = default)
    {
        var stores = await _client.ListStores(new ClientListStoresRequest { Name = _storeName }, null, cancellationToken);
        var store = stores.Stores?.FirstOrDefault(s => s.Name == _storeName);
        if (store == null)
        {
            var created = await _client.CreateStore(new ClientCreateStoreRequest { Name = _storeName }, null, cancellationToken);
            _client.StoreId = created.Id;
            _logger.LogInformation("OpenFGA store {Store} aangemaakt ({Id})", _storeName, created.Id);
        }
        else
        {
            _client.StoreId = store.Id;
        }

        var path = Path.Combine(AppContext.BaseDirectory, "Authz", "model.json");
        var wanted = ClientWriteAuthorizationModelRequest.FromJson(await File.ReadAllTextAsync(path, cancellationToken));

        var latest = (await _client.ReadLatestAuthorizationModel(null, cancellationToken))?.AuthorizationModel;
        if (latest != null && SameModel(latest, wanted))
        {
            _client.AuthorizationModelId = latest.Id;
        }
        else
        {
            var written = await _client.WriteAuthorizationModel(wanted, null, cancellationToken);
            _client.AuthorizationModelId = written.AuthorizationModelId;
            _logger.LogInformation("Nieuw autorisatiemodel geschreven ({Id})", written.AuthorizationModelId);
        }
    }

    public async Task<bool> IsAllowedAsync(string userId, string relation, int messageId)
    {
        var response = await _client.Check(new ClientCheckRequest
        {
            User = User(userId),
            Relation = relation,
            Object = Message(messageId),
        });
        return response.Allowed == true;
    }

    // Alle berichten waarop deze gebruiker de relatie heeft, bijvoorbeeld can_read voor de inbox.
    public async Task<List<int>> ListMessagesAsync(string userId, string relation)
    {
        var response = await _client.ListObjects(new ClientListObjectsRequest
        {
            User = User(userId),
            Relation = relation,
            Type = "message",
        });

        var ids = new List<int>();
        foreach (var obj in response.Objects ?? new List<string>())
        {
            if (obj.StartsWith("message:") && int.TryParse(obj.AsSpan("message:".Length), out var id))
            {
                ids.Add(id);
            }
        }
        return ids;
    }

    // Bij een nieuw bericht: wie is de afzender en wie de ontvanger. Beide in één transactie.
    public async Task WriteMessageAsync(int messageId, string senderId, string recipientId)
    {
        await _client.WriteTuples(new List<ClientTupleKey>
        {
            new() { User = User(senderId), Relation = "sender", Object = Message(messageId) },
            new() { User = User(recipientId), Relation = "recipient", Object = Message(messageId) },
        });
    }

    public async Task DeleteMessageAsync(int messageId, string senderId, string recipientId)
    {
        await _client.DeleteTuples(new List<ClientTupleKeyWithoutCondition>
        {
            new() { User = User(senderId), Relation = "sender", Object = Message(messageId) },
            new() { User = User(recipientId), Relation = "recipient", Object = Message(messageId) },
        });
    }

    // Is de fout afkomstig van de PDP (niet bereikbaar, of een fout antwoord)? Dan weigeren we.
    public static bool IsPdpFailure(Exception ex) =>
        ex is ApiException or FgaError or HttpRequestException or TaskCanceledException;

    private static string User(string userId) => "user:" + userId;

    private static string Message(int messageId) => "message:" + messageId;

    private static bool SameModel(AuthorizationModel current, WriteAuthorizationModelRequest wanted) =>
        current.SchemaVersion == wanted.SchemaVersion
        && JsonSerializer.Serialize(current.TypeDefinitions) == JsonSerializer.Serialize(wanted.TypeDefinitions);
}
