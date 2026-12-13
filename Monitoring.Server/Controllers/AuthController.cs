using System;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;
using Monitoring.Server.Data;
using Monitoring.Server.Security;
using Monitoring.Server.Services;
using Monitoring.Shared.DTOs;

namespace Monitoring.Server.Controllers;

[ApiController]
[Route("api/[controller]")]
public sealed class AuthController : ControllerBase
{
    private readonly MonitoringDbContext _dbContext;
    private readonly JwtTokenService _jwtTokenService;
    private readonly AuditLogService _auditLogService;

    public AuthController(
        MonitoringDbContext dbContext,
        JwtTokenService jwtTokenService,
        AuditLogService auditLogService)
    {
        _dbContext = dbContext;
        _jwtTokenService = jwtTokenService;
        _auditLogService = auditLogService;
    }

    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting("AuthLoginPolicy")]
    [ProducesResponseType(typeof(LoginResponseDto), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    public async Task<ActionResult<LoginResponseDto>> Login(
        [FromBody] LoginRequestDto request,
        CancellationToken cancellationToken = default)
    {
        string username = (request.Username ?? string.Empty).Trim();
        string password = request.Password ?? string.Empty;
        string remoteIp = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
            return Unauthorized(new { Message = "Username and password are required." });

        var user = await _dbContext.Users
            .FirstOrDefaultAsync(u => u.Username == username, cancellationToken);

        if (user == null || !user.IsActive || !JwtTokenService.VerifyPassword(password, user.PasswordHash))
        {
            await _auditLogService.RecordAsync(
                actor: $"anonymous:{username}",
                action: "UserLoginFailed",
                entityType: "User",
                entityId: username,
                details: $"Failed login attempt from {remoteIp}.",
                cancellationToken: cancellationToken);

            return Unauthorized(new { Message = "Invalid username or password." });
        }

        (string token, DateTimeOffset expiresAtUtc) = _jwtTokenService.IssueToken(user);

        await _auditLogService.RecordAsync(
            actor: $"user:{user.Username}",
            action: "UserLoggedIn",
            entityType: "User",
            entityId: user.Username,
            details: $"Role={user.Role} logged in from {remoteIp}.",
            cancellationToken: cancellationToken);

        return Ok(new LoginResponseDto
        {
            Token = token,
            Username = user.Username,
            Role = user.Role,
            ExpiresAtUtc = expiresAtUtc
        });
    }

    [HttpGet("me")]
    [Authorize]
    public IActionResult Me()
    {
        string username = User.Identity?.Name ?? "unknown";
        string role = User.FindFirst(ClaimTypes.Role)?.Value ?? "Viewer";
        return Ok(new { Username = username, Role = role });
    }
}
