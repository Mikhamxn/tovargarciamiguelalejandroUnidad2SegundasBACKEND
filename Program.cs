using BackendTorneosS.Contexto;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using DotNetEnv;
using Microsoft.IdentityModel.Tokens;
using System.Text;
using BackendTorneosS.Servicios;
using BackendTorneosS.Contexto;
using BackendTorneosS.Servicios;
using Microsoft.AspNetCore.Antiforgery;
using System.IdentityModel.Tokens.Jwt;

var builder = WebApplication.CreateBuilder(args);

// Carga de variables del archivo .env

DotNetEnv.Env.Load();

var jwtKey = Environment.GetEnvironmentVariable("JWT__KEY");
var jwtIssuer = Environment.GetEnvironmentVariable("JWT__ISSUER");
var jwtAudience = Environment.GetEnvironmentVariable("JWT__AUDIENCE");
var jwtMinutes = Environment.GetEnvironmentVariable("JWT__EXPIREMINUTES");
var DefaultConnection = Environment.GetEnvironmentVariable("DefaultConnection");
// Configuracion de JWT

builder.Services
  .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
  .AddJwtBearer(options =>
  {
      options.TokenValidationParameters = new TokenValidationParameters
      {
          ValidateIssuer = true,
          ValidateAudience = true,
          ValidateLifetime = true,
          ValidateIssuerSigningKey = true,
          ValidIssuer = jwtIssuer,
          ValidAudience = jwtAudience,
          IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtKey ?? "")),
          ClockSkew = TimeSpan.FromSeconds(30)
      };

      options.Events = new JwtBearerEvents
      {
          // 1) Toma el token desde la cookie
          OnMessageReceived = ctx =>
          {
              if (string.IsNullOrWhiteSpace(ctx.Token) &&
                  ctx.Request.Cookies.TryGetValue("access_token", out var t))
              {
                  ctx.Token = t;
              }
              return Task.CompletedTask;
          },

          // 2) Si falla la validación, loguea el motivo
          OnAuthenticationFailed = ctx =>
          {
              var logger = ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>()
                                .CreateLogger("JwtAuth");
              logger.LogError(ctx.Exception, "JWT authentication failed");
              return Task.CompletedTask;
          },

          // 3) Incluye detalle en el challenge (visible en Network headers)
          OnChallenge = ctx =>
          {
              if (!ctx.Handled)
              {
                  var err = ctx.Error ?? "invalid_token";
                  var desc = ctx.ErrorDescription ?? "authentication failed";
                  ctx.Response.Headers.Append("WWW-Authenticate", $"Bearer error=\"{err}\", error_description=\"{desc}\"");
              }
              return Task.CompletedTask;
          },

          // 4) Validación de revocación en DB (tu lógica)
          OnTokenValidated = async ctx =>
          {
              var db = ctx.HttpContext.RequestServices.GetRequiredService<DBContext>();
              var jti = ctx.Principal.FindFirst(JwtRegisteredClaimNames.Jti)?.Value;

              var invalid = !string.IsNullOrEmpty(jti) && await db.UsuarioSesion.AnyAsync(s =>
                  s.strJti == jti && (s.bitRevoked || s.datExpiracion <= DateTime.UtcNow));

              if (invalid)
                  ctx.Fail("token_revoked_or_expired_in_server");
          }
      };
  });


builder.Services.AddAuthorization();

// Add services to the container.
builder.Services.AddHttpClient(); // necesario para IHttpClientFactory
builder.Services.AddScoped<OpenAIService>();

builder.Services.AddControllers();
// Learn more about configuring Swagger/OpenAPI at https://aka.ms/aspnetcore/swashbuckle
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

builder.Services.AddDbContext<DBContext>(opts =>
    opts.UseSqlServer(DefaultConnection));

builder.Services.AddCors(options =>
{
    options.AddPolicy("PermitirFrontend", builder =>
    {
        builder.WithOrigins("http://localhost:5173", "http://mikhamxn.somee.com")
               .AllowAnyHeader()
               .AllowAnyMethod()
               .AllowCredentials();
    });
});

builder.Services.AddAntiforgery(o => {
    o.Cookie.Name = "XSRF-TOKEN";
    o.HeaderName = "X-XSRF-TOKEN";
    o.Cookie.SameSite = SameSiteMode.None;
    // En vez de Always, que sea según la petición (permite HTTP en Somee)
    o.Cookie.SecurePolicy = CookieSecurePolicy.SameAsRequest;
});




var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(c =>
    {
        c.SwaggerEndpoint("/swagger/v1/swagger.json", "MiAPI v1");

    });
}
app.UseHttpsRedirection();
app.UseHsts();


app.UseCors("PermitirFrontend");

// 1) Autenticación
app.UseAuthentication();

// 2) Autorización
app.UseAuthorization();


// Middleware para emitir cookie XSRF
app.Use(async (ctx, next) => {
    var af = ctx.RequestServices.GetRequiredService<IAntiforgery>();
    var tokens = af.GetAndStoreTokens(ctx);
    ctx.Response.Cookies.Append("XSRF-TOKEN", tokens.RequestToken!, new CookieOptions
    {
        HttpOnly = false,
        // Aquí también cambiamos a SameAsRequest para que funcione en HTTP y HTTPS
        Secure = ctx.Request.IsHttps,
        SameSite = SameSiteMode.None,
        Path = "/"
    });
    await next();
});


app.MapControllers();
app.Run();