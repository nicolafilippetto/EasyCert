using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace EasyCert.Core.Data.Migrations;

/// <inheritdoc />
public partial class _20261211082836_UploadedCertificatesAndInstallWindows : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.AddColumn<long>(
            name: "InstallNowRequestedAt",
            table: "Deployments",
            type: "INTEGER",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "InstallNowRequestedBy",
            table: "Deployments",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<string>(
            name: "PendingThumbprint",
            table: "Deployments",
            type: "TEXT",
            nullable: true);

        migrationBuilder.AddColumn<long>(
            name: "ScheduledAt",
            table: "Deployments",
            type: "INTEGER",
            nullable: true);

        migrationBuilder.AlterColumn<Guid>(
            name: "CaAccountId",
            table: "Certificates",
            type: "TEXT",
            nullable: true,
            oldClrType: typeof(Guid),
            oldType: "TEXT");

        migrationBuilder.AddColumn<string>(
            name: "Source",
            table: "Certificates",
            type: "TEXT",
            nullable: false,
            defaultValue: "Acme"); // existing certificates were all issued through ACME

        migrationBuilder.AddColumn<string>(
            name: "Source",
            table: "CertificateVersions",
            type: "TEXT",
            nullable: false,
            defaultValue: "Acme"); // existing certificates were all issued through ACME

        migrationBuilder.AddColumn<string>(
            name: "UploadedBy",
            table: "CertificateVersions",
            type: "TEXT",
            nullable: true);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropColumn(
            name: "InstallNowRequestedAt",
            table: "Deployments");

        migrationBuilder.DropColumn(
            name: "InstallNowRequestedBy",
            table: "Deployments");

        migrationBuilder.DropColumn(
            name: "PendingThumbprint",
            table: "Deployments");

        migrationBuilder.DropColumn(
            name: "ScheduledAt",
            table: "Deployments");

        migrationBuilder.DropColumn(
            name: "Source",
            table: "Certificates");

        migrationBuilder.DropColumn(
            name: "Source",
            table: "CertificateVersions");

        migrationBuilder.DropColumn(
            name: "UploadedBy",
            table: "CertificateVersions");

        migrationBuilder.AlterColumn<Guid>(
            name: "CaAccountId",
            table: "Certificates",
            type: "TEXT",
            nullable: false,
            defaultValue: new Guid("00000000-0000-0000-0000-000000000000"),
            oldClrType: typeof(Guid),
            oldType: "TEXT",
            oldNullable: true);
    }
}
