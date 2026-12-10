using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace EasyCert.Core.Data.Migrations;

/// <inheritdoc />
public partial class _20261210202406_NotificationSettings : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "NotificationSettings",
            columns: table => new
            {
                Id = table.Column<int>(type: "INTEGER", nullable: false),
                Recipients = table.Column<string>(type: "TEXT", nullable: false),
                ExpiryWarningDays = table.Column<string>(type: "TEXT", nullable: false),
                AgentOfflineMinutes = table.Column<int>(type: "INTEGER", nullable: false),
                SmtpHost = table.Column<string>(type: "TEXT", nullable: true),
                SmtpPort = table.Column<int>(type: "INTEGER", nullable: false),
                SmtpSecurity = table.Column<string>(type: "TEXT", nullable: false),
                SmtpUsername = table.Column<string>(type: "TEXT", nullable: true),
                SmtpPasswordProtected = table.Column<string>(type: "TEXT", nullable: true),
                SmtpFrom = table.Column<string>(type: "TEXT", nullable: false),
                UpdatedAt = table.Column<long>(type: "INTEGER", nullable: false),
                UpdatedBy = table.Column<string>(type: "TEXT", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_NotificationSettings", x => x.Id);
            });
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropTable(
            name: "NotificationSettings");
    }
}
