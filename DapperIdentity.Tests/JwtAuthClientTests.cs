using System.Net;
using CPE.DapperIdentity.Abstractions.Models;
using CPE.DapperIdentity.Jwt.Client;
using Microsoft.Extensions.Configuration;

namespace DapperIdentity.Tests;

/// <summary>
/// How <see cref="JwtAuthClient.RefreshToken"/> reports each way a refresh can fail.
/// </summary>
/// <remarks>
/// <c>JwtWasmClient.RefreshToken</c> clears the stored tokens only for
/// <see cref="AuthFailure.InvalidCredentials"/>, so the failure reason decides whether the user is
/// signed out. Until 2026-12-05 a network failure threw instead of returning a result: the
/// exception went up through the HTTP interceptor and failed the app's own request as if offline.
/// </remarks>
public sealed class JwtAuthClientTests
{
    private static JwtAuthClient ClientOver(HttpMessageHandler handler)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["AuthServer:Endpoint"] = "https://auth.example.test/" })
            .Build();
        return new JwtAuthClient(configuration) { CreateHttpClient = () => new HttpClient(handler) };
    }

    private static readonly RefreshTokenDto Pair = new() { Token = "access", RefreshToken = "refresh" };

    [Fact]
    public async Task A_refresh_that_never_reaches_the_server_fails_without_claiming_bad_credentials()
    {
        var client = ClientOver(new Handler(_ => throw new HttpRequestException("No such host is known.")));

        var result = await client.RefreshToken(Pair);

        Assert.False(result.Succeeded);
        Assert.Equal(AuthFailure.Unreachable, result.Failure);
    }

    [Fact]
    public async Task A_refresh_that_times_out_fails_without_claiming_bad_credentials()
    {
        // HttpClient reports its own timeout as a TaskCanceledException.
        var client = ClientOver(new Handler(_ => throw new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout.")));

        var result = await client.RefreshToken(Pair);

        Assert.Equal(AuthFailure.Unreachable, result.Failure);
    }

    [Fact]
    public async Task A_refused_refresh_is_still_invalid_credentials()
    {
        // The control: the reason that does sign the user out still comes back for a refusal.
        var client = ClientOver(new Handler(_ => new HttpResponseMessage(HttpStatusCode.BadRequest)));

        var result = await client.RefreshToken(Pair);

        Assert.Equal(AuthFailure.InvalidCredentials, result.Failure);
    }

    [Fact]
    public async Task A_successful_refresh_still_returns_the_new_tokens()
    {
        var client = ClientOver(new Handler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"token":"new-access","refreshToken":"new-refresh"}"""),
        }));

        var result = await client.RefreshToken(Pair);

        Assert.True(result.Succeeded);
        Assert.Equal(("new-access", "new-refresh"), (result.Tokens.Token, result.Tokens.RefreshToken));
    }

    private sealed class Handler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            => Task.FromResult(respond(request));
    }
}
