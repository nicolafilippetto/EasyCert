using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace EasyCert.Core.Data.Migrations;

/// <inheritdoc />
public partial class _20261210210839_CertificateGrants : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_Deployments_AgentId_CertificateId_Action",
            table: "Deployments");

        migrationBuilder.DropColumn(
            name: "Action",
            table: "Deployments");

        migrationBuilder.RenameColumn(
            name: "ActionsJson",
            table: "Agents",
            newName: "ConfiguredJson");

        // A certificate is now granted to a server once; several local targets replace several actions.
        migrationBuilder.Sql("DELETE FROM Deployments WHERE rowid NOT IN (SELECT MIN(rowid) FROM Deployments GROUP BY AgentId, CertificateId);");

        migrationBuilder.CreateIndex(
            name: "IX_Deployments_AgentId_CertificateId",
            table: "Deployments",
            columns: new[] { "AgentId", "CertificateId" },
            unique: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropIndex(
            name: "IX_Deployments_AgentId_CertificateId",
            table: "Deployments");

        migrationBuilder.RenameColumn(
            name: "ConfiguredJson",
            table: "Agents",
            newName: "ActionsJson");

        migrationBuilder.AddColumn<string>(
            name: "Action",
            table: "Deployments",
            type: "TEXT",
            nullable: false,
            defaultValue: "");

        migrationBuilder.CreateIndex(
            name: "IX_Deployments_AgentId_CertificateId_Action",
            table: "Deployments",
            columns: new[] { "AgentId", "CertificateId", "Action" },
            unique: true);
    }
}
