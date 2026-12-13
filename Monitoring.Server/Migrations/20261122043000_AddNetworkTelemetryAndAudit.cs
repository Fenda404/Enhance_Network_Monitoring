using System;
using Microsoft.EntityFrameworkCore.Migrations;
using Npgsql.EntityFrameworkCore.PostgreSQL.Metadata;

#nullable disable

namespace Monitoring.Server.Migrations;

public partial class AddNetworkTelemetryAndAudit : Migration
{
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<double>(
            name: "NetworkUploadBytesPerSecond", table: "Agents",
            type: "double precision", nullable: false, defaultValue: 0d);
        migrationBuilder.AddColumn<double>(
            name: "NetworkDownloadBytesPerSecond", table: "Agents",
            type: "double precision", nullable: false, defaultValue: 0d);
        migrationBuilder.AddColumn<double>(
            name: "NetworkLatencyMs", table: "Agents",
            type: "double precision", nullable: true);
        migrationBuilder.AddColumn<double>(
            name: "PacketLossPercent", table: "Agents",
            type: "double precision", nullable: false, defaultValue: 0d);
        migrationBuilder.AddColumn<string>(
            name: "LastTopProcessesJson", table: "Agents",
            type: "text", nullable: false, defaultValue: "[]");
        migrationBuilder.AddColumn<string>(
            name: "LastNetworkInterfacesJson", table: "Agents",
            type: "text", nullable: false, defaultValue: "[]");

        migrationBuilder.AddColumn<double>(
            name: "NetworkUploadBytesPerSecond", table: "Metrics",
            type: "double precision", nullable: false, defaultValue: 0d);
        migrationBuilder.AddColumn<double>(
            name: "NetworkDownloadBytesPerSecond", table: "Metrics",
            type: "double precision", nullable: false, defaultValue: 0d);
        migrationBuilder.AddColumn<double>(
            name: "NetworkLatencyMs", table: "Metrics",
            type: "double precision", nullable: true);
        migrationBuilder.AddColumn<double>(
            name: "PacketLossPercent", table: "Metrics",
            type: "double precision", nullable: false, defaultValue: 0d);
        migrationBuilder.AddColumn<string>(
            name: "TopProcessesJson", table: "Metrics",
            type: "text", nullable: false, defaultValue: "[]");

        migrationBuilder.CreateTable(
            name: "AuditLogs",
            columns: table => new
            {
                Id = table.Column<long>(type: "bigint", nullable: false)
                    .Annotation("Npgsql:ValueGenerationStrategy", NpgsqlValueGenerationStrategy.IdentityByDefaultColumn),
                Actor = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                Action = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                EntityType = table.Column<string>(type: "character varying(100)", maxLength: 100, nullable: false),
                EntityId = table.Column<string>(type: "character varying(150)", maxLength: 150, nullable: false),
                Details = table.Column<string>(type: "character varying(2000)", maxLength: 2000, nullable: false),
                CreatedAt = table.Column<DateTimeOffset>(type: "timestamp with time zone", nullable: false)
            },
            constraints: table => table.PrimaryKey("PK_AuditLogs", x => x.Id));

        migrationBuilder.CreateIndex(name: "IX_AuditLogs_CreatedAt", table: "AuditLogs", column: "CreatedAt");
        migrationBuilder.CreateIndex(name: "IX_AuditLogs_EntityType_EntityId", table: "AuditLogs", columns: new[] { "EntityType", "EntityId" });
    }

    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(name: "AuditLogs");
        migrationBuilder.DropColumn(name: "NetworkUploadBytesPerSecond", table: "Agents");
        migrationBuilder.DropColumn(name: "NetworkDownloadBytesPerSecond", table: "Agents");
        migrationBuilder.DropColumn(name: "NetworkLatencyMs", table: "Agents");
        migrationBuilder.DropColumn(name: "PacketLossPercent", table: "Agents");
        migrationBuilder.DropColumn(name: "LastTopProcessesJson", table: "Agents");
        migrationBuilder.DropColumn(name: "LastNetworkInterfacesJson", table: "Agents");
        migrationBuilder.DropColumn(name: "NetworkUploadBytesPerSecond", table: "Metrics");
        migrationBuilder.DropColumn(name: "NetworkDownloadBytesPerSecond", table: "Metrics");
        migrationBuilder.DropColumn(name: "NetworkLatencyMs", table: "Metrics");
        migrationBuilder.DropColumn(name: "PacketLossPercent", table: "Metrics");
        migrationBuilder.DropColumn(name: "TopProcessesJson", table: "Metrics");
    }
}
