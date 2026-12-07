using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Configuration;
using Microsoft.EntityFrameworkCore;
using Deltanium.Blocker;
using Deltanium.Blocker.Core;
using Deltanium.Blocker.Data;
using Deltanium.Blocker.Services;
using Deltanium.Blocker.Services.Utils;
using Deltanium.Blocker.Middleware;
using Deltanium.Blocker.Security;
using Serilog;
using Serilog.Events;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

// ProgramData secrets survive MSDeploy; then decrypt dpapi:* into process env.
DpapiEnvironment.LoadSiteProgramDataSecrets();
DpapiEnvironment.ExpandProcessEnvironment();

// Installed nodes (Windows service, systemd, launchd) keep their key, files and logs in DELTANIUM_HOME and read
// appsettings.json from the program folder. Without it nothing changes (IIS, dotnet run).
var deltaniumHome = Environment.GetEnvironmentVariable("DELTANIUM_HOME");
if (!string.IsNullOrWhiteSpace(deltaniumHome))
{
    Directory.CreateDirectory(deltaniumHome);
    Directory.SetCurrentDirectory(deltaniumHome);
}

// --- Serilog Configuration (START) ---
_ = BuildInfo.StartedAtUtc;
Log.Logger = new LoggerConfiguration()
    .MinimumLevel.Debug()
    .MinimumLevel.Override("Microsoft", LogEventLevel.Warning)
    .Enrich.FromLogContext()
    .WriteTo.Console(outputTemplate: "[{Timestamp:HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}")
    .WriteTo.File(
        Path.Combine(Directory.GetCurrentDirectory(), "logs", "blocker.log"), // Serilog will append date automatically
        rollingInterval: RollingInterval.Day,
        outputTemplate: "[{Timestamp:HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}")
    .CreateLogger();

try
{
    Log.Information("Starting Blocker Web Host {Version} on {Network}", BuildInfo.Summary, NetworkScope.Name);

    // Load configuration
    var config = NodeConfig.LoadDefaults();

    var builder = WebApplication.CreateBuilder(new WebApplicationOptions
    {
        Args = args,
        ContentRootPath = string.IsNullOrWhiteSpace(deltaniumHome) ? null : AppContext.BaseDirectory
    });
    builder.Services.AddWindowsService(o => o.ServiceName = "DeltaniumBlocker"); // no-op unless run as a Windows service
    builder.Configuration.AddDpapiDecryptedOverrides();
    var centralApiUrl = builder.Configuration["CentralApiUrl"] ?? Environment.GetEnvironmentVariable("CENTRAL_API_URL");
    if (!string.IsNullOrWhiteSpace(centralApiUrl))
    {
        var uri = Uri.TryCreate(centralApiUrl.Trim(), UriKind.Absolute, out var u) && (u.Scheme == Uri.UriSchemeHttp || u.Scheme == Uri.UriSchemeHttps) ? u : null;
        if (uri != null)
        {
            config = config.With(centralEndpoint: uri);
        }
    }
    var blockVersion = builder.Configuration["BlockVersion"];
    if (!string.IsNullOrWhiteSpace(blockVersion))
    {
        config = config.With(blockVersion: blockVersion.Trim());
    }

    var apiUrl = config.CentralEndpoint.ToString().TrimEnd('/');

    // Optionally fetch Central API public key if not set (for verifying decision and block-slot signatures)
    if (string.IsNullOrWhiteSpace(config.CentralApiPublicKey))
    {
        var apiUrlForFetch = apiUrl;
        try
        {
            using var http = new HttpClient();
            var keyResp = await http.GetAsync($"{apiUrlForFetch.TrimEnd('/')}/api/blockcreatornode/decision-key");
            if (keyResp.IsSuccessStatusCode)
            {
                var keyJson = await keyResp.Content.ReadAsStringAsync();
                var keyDoc = System.Text.Json.JsonDocument.Parse(keyJson);
                var pk = keyDoc.RootElement.GetProperty("publicKey").GetString();
                if (!string.IsNullOrWhiteSpace(pk))
                {
                    config = config.With(centralApiPublicKey: pk.Trim());
                    Log.Information("Fetched Central API public key from decision-key endpoint.");
                }
            }
        }
        catch (Exception ex)
        {
            Log.Debug(ex, "Could not fetch Central API public key; will use key from decision response if not set.");
        }
    }

    // Public URL registered with Central (may be https://blocker-1.deltanium.com).
    // Behind IIS/ANCM do not bind Kestrel to that public URL — ANCM owns the listen socket.
    var nodeEndpoint = Environment.GetEnvironmentVariable("NODE_ENDPOINT") ?? config.NodeEndpoint;
    var hostedInIis =
        !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_IIS_HTTP_PORT")) ||
        !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("ASPNETCORE_IIS_HTTPAUTH"));
    if (!hostedInIis)
    {
        var listenUrls = Environment.GetEnvironmentVariable("ASPNETCORE_URLS")
            ?? Environment.GetEnvironmentVariable("LISTEN_URLS");
        if (string.IsNullOrWhiteSpace(listenUrls))
        {
            // If NODE_ENDPOINT is https (public hostname), fall back to local HTTP listen.
            listenUrls = nodeEndpoint.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                ? "http://127.0.0.1:5003"
                : nodeEndpoint;
        }
        builder.WebHost.UseUrls(listenUrls);
    }
    builder.Host.UseSerilog();

    var voucher = Environment.GetEnvironmentVariable("VOUCHER")
        ?? builder.Configuration["NodeRegistration:Voucher"]
        ?? builder.Configuration["VOUCHER"];
    if (string.IsNullOrWhiteSpace(voucher))
        throw new InvalidOperationException(
            "Node registration voucher required. Set VOUCHER or NodeRegistration:Voucher (user-secrets).");

    // Register ILogger
    builder.Services.AddSingleton(Log.Logger);
    builder.Services.AddLogging(loggingBuilder => loggingBuilder.AddSerilog(dispose: true));

    // Register NodeRegistrationService and perform initial registration
    builder.Services.AddSingleton<NodeRegistrationService>(provider =>
    {
        var logger = provider.GetRequiredService<ILogger<NodeRegistrationService>>();
        return new NodeRegistrationService(apiUrl, nodeEndpoint, voucher, logger);
    });

    using var loggerFactory = LoggerFactory.Create(loggingBuilder => loggingBuilder.AddSerilog());
    var registrationService = new NodeRegistrationService(apiUrl, nodeEndpoint, voucher, loggerFactory.CreateLogger<NodeRegistrationService>());
    var registrationResult = await registrationService.RegisterNodeIfNeededAsync();
    if (!string.IsNullOrWhiteSpace(config.CentralApiPublicKey) && File.Exists("node_info.json"))
        await registrationService.SaveCentralApiPublicKeyAsync(config.CentralApiPublicKey);
    var useLocalDecision = string.Equals(Environment.GetEnvironmentVariable("USE_LOCAL_DECISION"), "true", StringComparison.OrdinalIgnoreCase);

    if (!registrationResult.Success)
    {
        if (useLocalDecision)
        {
            Log.Warning("Node registration failed (Central API unavailable). USE_LOCAL_DECISION=true, continuing for local dev.");
        }
        else
        {
            Log.Error($"Node registration failed: {registrationResult.ErrorMessage}");
            Environment.Exit(1);
        }
    }

    // Prefer keys from registration result, then reload node_info (NODE_ENDPOINT must not drop keys).
    if (registrationResult.Success
        && !string.IsNullOrWhiteSpace(registrationResult.PublicKey)
        && !string.IsNullOrWhiteSpace(registrationResult.PrivateKey))
    {
        config = config.With(
            nodePublicKey: registrationResult.PublicKey,
            nodePrivateKey: registrationResult.PrivateKey,
            nodeEndpoint: nodeEndpoint);
    }
    else
    {
        config = NodeConfig.LoadDefaults();
    }

    builder.Services.AddSingleton(config);

    // Built-in DLTP listener (off unless Dltp:Port is set), for Block Creators on a home or personal computer:
    // tcps://<public IP>:<port> with no domain, authenticated by the node key. See Dltp/NodeDltpService.cs.
    var dltpConfig = config;
    builder.Services.AddSingleton(new Deltanium.Blocker.Dltp.NodeDltpOptions
    {
        NodeKey = () =>
        {
            try { return new NBitcoin.Key(Convert.FromHexString(dltpConfig.NodePrivateKey)); }
            catch { return null; }
        },
        CentralUrl = () => dltpConfig.CentralEndpoint.ToString(),
        Role = "blockcreatornode"
    });
    builder.Services.AddHostedService<Deltanium.Blocker.Dltp.NodeDltpService>();
    builder.Services.AddHttpClient();
    builder.Services.AddHostedService<Deltanium.Blocker.Services.NodePqBindingService>();

    if (config.NodePublicKey == "NODE_PUBKEY_PLACEHOLDER" || config.NodePrivateKey == "NODE_PRIVKEY_PLACEHOLDER" ||
        string.IsNullOrWhiteSpace(config.NodePrivateKey))
    {
        Log.Error("Node keys not found. Set NODE_PRIVATE_KEY (DPAPI, ProgramData env) or complete registration (node_info.json).");
        Environment.Exit(1);
    }

    Log.Information($"Node Public Key: {config.NodePublicKey.Substring(0, Math.Min(20, config.NodePublicKey.Length))}...");
    Log.Information("Node key source: {Source}", !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("NODE_PRIVATE_KEY"))
        ? "NODE_PRIVATE_KEY (DPAPI env)" : "node_info.json (plaintext; move it to DPAPI with Scripts/Rotate-BlockerNodeKey.ps1)");
    Log.Information($"Central API: {config.CentralEndpoint}");
    Log.Information($"Node Endpoint: {nodeEndpoint}");
    if (useLocalDecision)
        Log.Information("USE_LOCAL_DECISION=true: accepting transactions without Central Decision API.");

    var storageProvider = builder.Configuration["Storage:Provider"] ?? "Json";
    var connectionString = builder.Configuration.GetConnectionString("Default");

    if (string.Equals(storageProvider, "MySql", StringComparison.OrdinalIgnoreCase))
    {
        if (string.IsNullOrWhiteSpace(connectionString))
        {
            throw new InvalidOperationException(
                "MySQL enabled but ConnectionStrings:Default is empty. " +
                "Set via User Secrets (id: deltanium-blocker-local-secrets).");
        }

        var serverVersion = new MySqlServerVersion(new Version(8, 4, 0));
        builder.Services.AddDbContextFactory<BlockerDbContext>(options =>
            options.UseMySql(connectionString, serverVersion));
        builder.Services.AddSingleton<IBlockStore, MySqlBlockStore>();
        builder.Services.AddSingleton<IMempoolStore, MySqlMempoolStore>();
        Log.Information("Blocker Storage:Provider=MySql");
    }
    else
    {
        builder.Services.AddSingleton<IBlockStore>(_ => new JsonBlockStore("blocks.json"));
        builder.Services.AddSingleton<IMempoolStore>(_ => new JsonMempoolStore("mempool.json"));
        Log.Information("Blocker Storage:Provider=Json");
    }

    // Register other services
    builder.Services.AddSingleton<TransactionPool>(provider =>
        new TransactionPool(provider.GetRequiredService<IMempoolStore>(), provider.GetRequiredService<ILogger<TransactionPool>>()));
    builder.Services.AddSingleton<DecisionClient>(provider =>
        new DecisionClient(apiUrl, provider.GetRequiredService<ILogger<DecisionClient>>()));
    builder.Services.AddSingleton<NodeState>(provider =>
        new NodeState(provider.GetRequiredService<IBlockStore>()));
    builder.Services.AddSingleton<CentralCoordinatorClient>(provider =>
        new CentralCoordinatorClient(config, provider.GetRequiredService<ILogger<CentralCoordinatorClient>>()));
    builder.Services.AddSingleton(provider => new Deltanium.Blocker.Services.Social.SocialIndexService(provider.GetRequiredService<NodeState>()));
    builder.Services.AddSingleton<Deltanium.Blocker.Services.Ledger.ChainLedgerService>(provider =>
        new Deltanium.Blocker.Services.Ledger.ChainLedgerService(provider.GetRequiredService<NodeState>()));
    builder.Services.AddSingleton<BlockValidator>(provider =>
        new BlockValidator(config, provider.GetRequiredService<ILogger<BlockValidator>>(),
            provider.GetRequiredService<Deltanium.Blocker.Services.Ledger.ChainLedgerService>()));
    builder.Services.AddSingleton<BlockBuilder>(provider =>
        new BlockBuilder(config, provider.GetRequiredService<TransactionPool>(), provider.GetRequiredService<NodeState>(), provider.GetRequiredService<ILogger<BlockBuilder>>(),
            provider.GetRequiredService<Deltanium.Blocker.Services.Ledger.ChainLedgerService>()));
    builder.Services.AddSingleton<TransactionValidationService>(provider =>
    {
        var v = new TransactionValidationService(
            provider.GetRequiredService<ILogger<TransactionValidationService>>(),
            config.CentralApiPublicKey,
            config.SuperAdminPublicKey);
        var chainLedger = provider.GetRequiredService<Deltanium.Blocker.Services.Ledger.ChainLedgerService>();
        v.LedgerAuthUsedBefore = (sig, seq) => chainLedger.Snapshot().AuthUsedBefore(sig, seq);
        var nodeState = provider.GetRequiredService<NodeState>();
        var mempool = provider.GetRequiredService<TransactionPool>();
        v.LedgerContextFor = (seq, earlier) => Deltanium.Blocker.Services.Ledger.LedgerContexts.From(
            chainLedger.Snapshot(), nodeState.Chain, mempool.Snapshot(), earlier, seq, config.SuperAdminPublicKey);
        var social = provider.GetRequiredService<Deltanium.Blocker.Services.Social.SocialIndexService>();
        v.DsaBindingFor = pk => social.Read(i => i.Binding(pk));
        v.RotationCheck = c => social.Read(i => i.RotationError(c));
        Deltanium.Blocker.Dltp.DltpRoutingHandler.BindingFor = pk => social.Read(i => i.Binding(pk));
        return v;
    });
    builder.Services.AddSingleton<MetricsService>();
    builder.Services.AddSingleton<Deltanium.Blocker.Services.Ledger.ILedgerProofClient>(_ =>
        new Deltanium.Blocker.Services.Ledger.LedgerProofClient(config.CentralEndpoint));
    builder.Services.AddSingleton<Deltanium.Blocker.Services.Ledger.BalanceCheckService>(provider =>
        new Deltanium.Blocker.Services.Ledger.BalanceCheckService(
            provider.GetRequiredService<Deltanium.Blocker.Services.Ledger.ILedgerProofClient>(),
            provider.GetRequiredService<NodeState>(),
            provider.GetRequiredService<TransactionPool>(),
            builder.Configuration["Ledger:BalanceCheck"],
            provider.GetRequiredService<ILogger<Deltanium.Blocker.Services.Ledger.BalanceCheckService>>()));
    builder.Services.AddSingleton<Deltanium.Blocker.Services.Peers.PeerDirectory>(provider =>
        new Deltanium.Blocker.Services.Peers.PeerDirectory(config, log: provider.GetRequiredService<ILogger<Deltanium.Blocker.Services.Peers.PeerDirectory>>()));
    builder.Services.AddSingleton<Deltanium.Blocker.Services.Peers.PeerBlockAcceptor>(provider =>
        new Deltanium.Blocker.Services.Peers.PeerBlockAcceptor(config, provider.GetRequiredService<NodeState>(),
            provider.GetRequiredService<TransactionPool>(), provider.GetRequiredService<BlockValidator>(),
            provider.GetRequiredService<TransactionValidationService>(),
            provider.GetRequiredService<Deltanium.Blocker.Services.Peers.PeerDirectory>(),
            provider.GetRequiredService<ILogger<Deltanium.Blocker.Services.Peers.PeerBlockAcceptor>>()));
    builder.Services.AddSingleton<Deltanium.Blocker.Services.Peers.PeerSyncService>(provider =>
        new Deltanium.Blocker.Services.Peers.PeerSyncService(provider.GetRequiredService<Deltanium.Blocker.Services.Peers.PeerDirectory>(),
            provider.GetRequiredService<Deltanium.Blocker.Services.Peers.PeerBlockAcceptor>(), provider.GetRequiredService<NodeState>(),
            log: provider.GetRequiredService<ILogger<Deltanium.Blocker.Services.Peers.PeerSyncService>>()));
    builder.Services.AddHostedService(provider => provider.GetRequiredService<Deltanium.Blocker.Services.Peers.PeerSyncService>());
    builder.Services.AddSingleton<NodeHost>(provider =>
    {
        var host = ActivatorUtilities.CreateInstance<NodeHost>(provider);
        host.PeerSync = provider.GetRequiredService<Deltanium.Blocker.Services.Peers.PeerSyncService>();
        return host;
    });

    Log.Information("Starting Deltanium Block Creator node (MVP)...");

    // Add services to the container.
    builder.Services.AddControllers();
    var corsOrigins = CorsOrigins.Resolve(builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>());
    builder.Services.AddCors(o => o.AddDefaultPolicy(p => p.WithOrigins(corsOrigins).AllowAnyMethod().AllowAnyHeader()));
    Log.Information("CORS AllowedOrigins: {Origins}", string.Join(", ", corsOrigins));
    builder.Services.AddEndpointsApiExplorer();

    // Per-client limits on the public API (POST /api/chain/blocks, tx submits, reads); this host's own services are not limited.
    var rateLimited = ClientRateLimits.Enabled(Environment.GetEnvironmentVariable);
    if (rateLimited)
        builder.Services.AddClientRateLimits(ClientRateLimits.WithOverrides(BlockerRateLimits.Rules, Environment.GetEnvironmentVariable));

    var app = builder.Build();

    if (string.Equals(storageProvider, "MySql", StringComparison.OrdinalIgnoreCase))
    {
        using var scope = app.Services.CreateScope();
        var factory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<BlockerDbContext>>();
        using var db = factory.CreateDbContext();
        db.Database.EnsureCreated();
    }

    // Configure the HTTP request pipeline.
    // if (app.Environment.IsDevelopment())
    // {
    //    // Swagger removed
    // }

    app.UseSerilogRequestLogging();
    app.UseMiddleware<ExceptionHandlingMiddleware>();
    app.UseCors();
    if (rateLimited) app.UseRateLimiter();
    app.UseAuthorization();
    app.MapControllers();
    app.MapGet("/health", () => Results.Ok(new { status = "ok" }));
    app.MapGet("/api/version", () => Results.Ok(BuildInfo.Describe("blocker")));
    app.MapGet("/metrics", (MetricsService metrics) => Results.Ok(metrics.Snapshot()));

    // Start NodeHost in a background task
    _ = Task.Run(() => app.Services.GetRequiredService<NodeHost>().RunAsync());

    app.Run();
}
catch (Exception ex)
{
    Log.Fatal(ex, "Host terminated unexpectedly");
}
finally
{
    Log.CloseAndFlush();
}
