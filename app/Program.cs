using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;
using Unbreakable.Authz;
using Unbreakable.Data;
using Unbreakable.Models;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddDbContext<UnbreakableContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("Unbreakable")));

builder.Services.AddSingleton<Authorizer>();

// ------------------------------------------------------------------ authenticatie (Keycloak)
// De API aanvaardt enkel een access token van Keycloak voor deze API.
var keycloak = builder.Configuration.GetSection("Keycloak");
var issuer = keycloak["Authority"];
var audience = keycloak["Audience"] ?? "unbreakable-api";
var spaClientId = keycloak["ClientId"] ?? "unbreakable-spa";

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = issuer;
        // Sleutels (JWKS) intern ophalen bij Keycloak, niet via het internet.
        var metadataAddress = keycloak["MetadataAddress"];
        if (!string.IsNullOrEmpty(metadataAddress))
        {
            options.MetadataAddress = metadataAddress;
        }
        options.RequireHttpsMetadata = keycloak.GetValue("RequireHttpsMetadata", true);
        // Claims niet hernoemen: sub blijft sub.
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuerSigningKey = true,
            RequireSignedTokens = true,
            ValidAlgorithms = new[] { SecurityAlgorithms.RsaSha256 },
            ValidateIssuer = true,
            ValidIssuer = issuer,
            ValidateAudience = true,
            ValidAudience = audience,
            ValidateLifetime = true,
            RequireExpirationTime = true,
            ClockSkew = TimeSpan.FromSeconds(30),
            NameClaimType = "preferred_username",
        };
        options.Events = new JwtBearerEvents
        {
            // Bijkomend: het token moet uitgegeven zijn aan onze SPA en een access token zijn.
            OnTokenValidated = context =>
            {
                var principal = context.Principal;
                if (principal?.FindFirstValue("azp") != spaClientId)
                {
                    context.Fail("Token is niet uitgegeven aan de SPA.");
                }
                else if (!string.Equals(principal.FindFirstValue("typ"), "Bearer", StringComparison.OrdinalIgnoreCase))
                {
                    context.Fail("Geen access token.");
                }
                else if (!IsValidSub(principal.FindFirstValue("sub")))
                {
                    context.Fail("Ongeldige claim sub.");
                }
                return Task.CompletedTask;
            },
        };
    });

builder.Services.AddAuthorization();

var app = builder.Build();

// Databank aanmaken. We vullen ze niet met voorbeeldberichten: er mag enkel ciphertext in staan.
// De databank kan iets later opstarten dan de app, dus we proberen een paar keer.
using (var scope = app.Services.CreateScope())
{
    var context = scope.ServiceProvider.GetRequiredService<UnbreakableContext>();
    var logger = scope.ServiceProvider.GetRequiredService<ILogger<Program>>();

    for (var attempt = 1; attempt <= 30; attempt++)
    {
        try
        {
            context.Database.EnsureCreated();
            // EnsureCreated maakt geen nieuwe tabellen in een bestaande databank, dus Users apart.
            context.Database.ExecuteSqlRaw(
                "CREATE TABLE IF NOT EXISTS \"Users\" (" +
                "\"Sub\" character varying(64) NOT NULL PRIMARY KEY, " +
                "\"Username\" character varying(255) NOT NULL); " +
                "CREATE UNIQUE INDEX IF NOT EXISTS \"IX_Users_Username\" ON \"Users\" (\"Username\");");
            break;
        }
        catch (Exception ex) when (attempt < 30)
        {
            logger.LogWarning("Databank nog niet bereikbaar ({Error}), poging {Attempt}", ex.Message, attempt);
            Thread.Sleep(2000);
        }
    }

    // De PDP klaarzetten: store en autorisatiemodel. Ook OpenFGA kan later opstarten.
    var authorizer = app.Services.GetRequiredService<Authorizer>();
    for (var attempt = 1; attempt <= 30; attempt++)
    {
        try
        {
            await authorizer.InitializeAsync();
            break;
        }
        catch (Exception ex) when (attempt < 30)
        {
            logger.LogWarning("OpenFGA nog niet bereikbaar ({Error}), poging {Attempt}", ex.Message, attempt);
            await Task.Delay(2000);
        }
    }
}

app.UseDeveloperExceptionPage();

// De SPA: index.html, JavaScript en CSS uit wwwroot.
app.UseDefaultFiles();
app.UseStaticFiles();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => "ok");

// De API. Elk verzoek heeft een geldig access token nodig.
// Wie wat mag, beslist OpenFGA: hier staan geen autorisatieregels.
var api = app.MapGroup("/api").RequireAuthorization();

// Onthoud de naam bij het id, zodat anderen je als ontvanger kunnen kiezen.
// Is de PDP niet bereikbaar, dan weigeren we (fail closed).
api.AddEndpointFilter(async (context, next) =>
{
    var http = context.HttpContext;
    var db = http.RequestServices.GetRequiredService<UnbreakableContext>();
    var sub = http.User.FindFirstValue("sub");
    var username = http.User.FindFirstValue("preferred_username");
    if (!string.IsNullOrEmpty(username))
    {
        // Een naam hoort bij één id: een oude koppeling met dezelfde naam valt weg.
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"DELETE FROM \"Users\" WHERE \"Username\" = {username} AND \"Sub\" <> {sub}");
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"INSERT INTO \"Users\" (\"Sub\", \"Username\") VALUES ({sub}, {username}) ON CONFLICT (\"Sub\") DO UPDATE SET \"Username\" = EXCLUDED.\"Username\"");
    }

    try
    {
        return await next(context);
    }
    catch (Exception ex) when (Authorizer.IsPdpFailure(ex))
    {
        http.RequestServices.GetRequiredService<ILogger<Program>>()
            .LogError(ex, "PDP niet bereikbaar of fout antwoord");
        return Results.Problem("De autorisatie is tijdelijk niet beschikbaar.", statusCode: StatusCodes.Status503ServiceUnavailable);
    }
});

// Namen van wie je berichten stuurde of ontving, om een ontvanger te kiezen of te filteren.
api.MapGet("/users", async (ClaimsPrincipal user, UnbreakableContext db, Authorizer authz) =>
{
    var sub = Sub(user);
    var readable = await authz.ListMessagesAsync(sub, Authorizer.CanRead);
    var sent = await authz.ListMessagesAsync(sub, Authorizer.CanDelete);

    var subs = await db.Messages
        .Where(m => readable.Contains(m.Id) || sent.Contains(m.Id))
        .Select(m => readable.Contains(m.Id) ? m.Sender : m.Recipient)
        .Distinct()
        .ToListAsync();

    var names = await db.Users.Where(u => subs.Contains(u.Sub)).Select(u => u.Username).ToListAsync();
    return Results.Ok(names.OrderBy(n => n).ToList());
});

// Je inbox: de berichten waarvoor de PDP zegt dat je ze mag lezen. Optioneel ?from=<naam>.
api.MapGet("/messages", async (ClaimsPrincipal user, UnbreakableContext db, Authorizer authz, string from = null) =>
{
    var ids = await authz.ListMessagesAsync(Sub(user), Authorizer.CanRead);
    var inbox = db.Messages.Where(m => ids.Contains(m.Id));

    // Filteren op afzender is zoeken, geen autorisatie: het gebeurt binnen wat je mag lezen.
    if (!string.IsNullOrEmpty(from))
    {
        var fromSub = await db.Users.Where(u => u.Username == from).Select(u => u.Sub).FirstOrDefaultAsync();
        inbox = inbox.Where(m => m.Sender == fromSub);
    }

    var messages = await inbox.OrderByDescending(m => m.SentAt).ToListAsync();
    return Results.Ok(await ToDtos(messages, db));
});

// Berichten die je zelf verstuurde. Je mag ze niet lezen, enkel verwijderen,
// dus je ziet enkel aan wie en wanneer.
api.MapGet("/messages/sent", async (ClaimsPrincipal user, UnbreakableContext db, Authorizer authz) =>
{
    var ids = await authz.ListMessagesAsync(Sub(user), Authorizer.CanDelete);
    var messages = await db.Messages.Where(m => ids.Contains(m.Id)).OrderByDescending(m => m.SentAt).ToListAsync();
    var names = await Names(messages.Select(m => m.Recipient), db);
    return Results.Ok(messages.Select(m => new SentMessageDto(m.Id, Name(names, m.Recipient), m.SentAt)).ToList());
});

api.MapGet("/messages/export", async (ClaimsPrincipal user, UnbreakableContext db, Authorizer authz) =>
{
    var ids = await authz.ListMessagesAsync(Sub(user), Authorizer.CanRead);
    var messages = await db.Messages.Where(m => ids.Contains(m.Id)).OrderBy(m => m.SentAt).ToListAsync();
    return Results.Text(JsonConvert.SerializeObject(await ToDtos(messages, db), Formatting.Indented), "application/json");
});

api.MapGet("/messages/{id:int}", async (int id, ClaimsPrincipal user, UnbreakableContext db, Authorizer authz) =>
{
    // Eerst de PDP, dan pas de databank: zo verraadt het antwoord niet of het bericht bestaat.
    if (!await authz.IsAllowedAsync(Sub(user), Authorizer.CanRead, id))
    {
        return Results.Forbid();
    }

    var message = await db.Messages.FindAsync(id);
    return message == null ? Results.NotFound() : Results.Ok((await ToDtos(new[] { message }, db))[0]);
});

api.MapPost("/messages", async (NewMessage input, ClaimsPrincipal user, UnbreakableContext db, Authorizer authz) =>
{
    // Invoer controleren (geen autorisatie): enkel het alfabet van modulo 37 en een MAC in hex.
    if (input == null
        || string.IsNullOrWhiteSpace(input.Recipient)
        || input.Ciphertext == null || !Regex.IsMatch(input.Ciphertext, "^[A-Z0-9_]{1,2000}$", RegexOptions.None, RegexTimeout)
        || input.Mac == null || !Regex.IsMatch(input.Mac, "^[0-9a-f]{64}$", RegexOptions.None, RegexTimeout)
        || input.KeyLine < 1)
    {
        return Results.BadRequest("Ongeldig bericht.");
    }

    // De afzender is altijd wie in het token staat, nooit wat de SPA meestuurt.
    var sender = Sub(user);
    var recipientName = input.Recipient.Trim();
    var recipient = await db.Users.Where(u => u.Username == recipientName).Select(u => u.Sub).FirstOrDefaultAsync();
    if (recipient == null)
    {
        return Results.BadRequest("Onbekende ontvanger. Die moet minstens één keer ingelogd hebben.");
    }

    var message = new Message
    {
        Sender = sender,
        Recipient = recipient,
        Ciphertext = input.Ciphertext,
        KeyLine = input.KeyLine,
        Mac = input.Mac,
        SentAt = DateTime.UtcNow,
    };
    db.Messages.Add(message);
    await db.SaveChangesAsync();

    // Wie afzender en ontvanger is, gaat als tuples naar de PDP.
    // Lukt dat niet, dan halen we het bericht weer weg: zonder tuples kan niemand het lezen.
    try
    {
        await authz.WriteMessageAsync(message.Id, sender, recipient);
    }
    catch (Exception ex) when (Authorizer.IsPdpFailure(ex))
    {
        db.Messages.Remove(message);
        await db.SaveChangesAsync();
        throw;
    }

    return Results.Created($"/api/messages/{message.Id}", new { id = message.Id });
});

api.MapDelete("/messages/{id:int}", async (int id, ClaimsPrincipal user, UnbreakableContext db, Authorizer authz, ILogger<Program> logger) =>
{
    if (!await authz.IsAllowedAsync(Sub(user), Authorizer.CanDelete, id))
    {
        return Results.Forbid();
    }

    var message = await db.Messages.FindAsync(id);
    if (message == null)
    {
        return Results.NotFound();
    }

    db.Messages.Remove(message);
    await db.SaveChangesAsync();

    // De tuples opruimen. Mislukt dat, dan wijzen ze naar een bericht dat niet meer bestaat.
    try
    {
        await authz.DeleteMessageAsync(message.Id, message.Sender, message.Recipient);
    }
    catch (Exception ex) when (Authorizer.IsPdpFailure(ex))
    {
        logger.LogWarning(ex, "Tuples van bericht {Id} niet verwijderd", message.Id);
    }

    return Results.NoContent();
});

app.Run();

static string Sub(ClaimsPrincipal user) => user.FindFirstValue("sub");

// Keycloak geeft een UUID als sub. Alles wat daar niet op lijkt, weigeren we.
static bool IsValidSub(string sub) =>
    !string.IsNullOrEmpty(sub) && Regex.IsMatch(sub, "^[A-Za-z0-9-]{1,40}$", RegexOptions.None, RegexTimeout);

static async Task<Dictionary<string, string>> Names(IEnumerable<string> subs, UnbreakableContext db)
{
    var list = subs.Distinct().ToList();
    return await db.Users.Where(u => list.Contains(u.Sub)).ToDictionaryAsync(u => u.Sub, u => u.Username);
}

static string Name(Dictionary<string, string> names, string sub) =>
    names.TryGetValue(sub, out var name) ? name : "(onbekend)";

static async Task<List<MessageDto>> ToDtos(IEnumerable<Message> messages, UnbreakableContext db)
{
    var list = messages.ToList();
    var names = await Names(list.SelectMany(m => new[] { m.Sender, m.Recipient }), db);
    return list
        .Select(m => new MessageDto(m.Id, Name(names, m.Sender), Name(names, m.Recipient), m.Ciphertext, m.KeyLine, m.Mac, m.SentAt))
        .ToList();
}

partial class Program
{
    private static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(100);
}

record NewMessage(string Recipient, string Ciphertext, int KeyLine, string Mac);

record MessageDto(int Id, string Sender, string Recipient, string Ciphertext, int KeyLine, string Mac, DateTime SentAt);

record SentMessageDto(int Id, string Recipient, DateTime SentAt);
