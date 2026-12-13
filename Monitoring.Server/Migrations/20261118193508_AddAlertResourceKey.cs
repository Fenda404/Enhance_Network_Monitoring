using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace Monitoring.Server.Migrations
{
    /// <inheritdoc />
    public partial class AddAlertResourceKey : Migration
    {
        /// <inheritdoc />
        protected override void Up(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.AddColumn<string>(
                name: "ResourceKey",
                table: "Alerts",
                type: "character varying(500)",
                maxLength: 500,
                nullable: true);

            migrationBuilder.CreateIndex(
                name: "IX_Alerts_AgentId_AlertType_ResourceKey_IsResolved",
                table: "Alerts",
                columns: new[] { "AgentId", "AlertType", "ResourceKey", "IsResolved" });
        }

        /// <inheritdoc />
        protected override void Down(MigrationBuilder migrationBuilder)
        {
            migrationBuilder.DropIndex(
                name: "IX_Alerts_AgentId_AlertType_ResourceKey_IsResolved",
                table: "Alerts");

            migrationBuilder.DropColumn(
                name: "ResourceKey",
                table: "Alerts");
        }
    }
}
