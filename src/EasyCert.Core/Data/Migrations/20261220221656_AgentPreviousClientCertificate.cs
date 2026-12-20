using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace EasyCert.Core.Data.Migrations;

/// <inheritdoc />
public partial class _20261220221656_AgentPreviousClientCertificate : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<string>(
            name: "PreviousClientCertThumbprint",
            table: "Agents",
            type: "TEXT",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "PreviousClientCertThumbprint",
            table: "Agents");
    }
}
