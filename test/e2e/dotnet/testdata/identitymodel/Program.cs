using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using System.Text.Json;
using Microsoft.IdentityModel.Tokens;

var expected = args.Single();
var handler = new JwtSecurityTokenHandler();
var jwt = handler.WriteToken(new JwtSecurityToken(issuer: "fixture"));
if (handler.ReadJwtToken(jwt).Issuer != "fixture" || Base64UrlEncoder.Encode("abc") != "YWJj")
    throw new Exception("IdentityModel check failed");

using var manifest = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Probe.deps.json")));
var root = manifest.RootElement;
var target = root.GetProperty("targets").GetProperty(root.GetProperty("runtimeTarget").GetProperty("name").GetString());
foreach (var name in new[] {
    "System.IdentityModel.Tokens.Jwt",
    "Microsoft.IdentityModel.Tokens",
    "Microsoft.IdentityModel.JsonWebTokens",
    "Microsoft.IdentityModel.Logging",
    "Microsoft.IdentityModel.Abstractions"
})
{
    var key = name + "/" + expected;
    target.GetProperty(key);
    root.GetProperty("libraries").GetProperty(key);
    var version = Assembly.Load(name).GetName().Version.ToString(3);
    Console.WriteLine(name + " " + version);
    if (version != expected)
        throw new Exception($"Expected {name} {expected}, loaded {version}");
}
