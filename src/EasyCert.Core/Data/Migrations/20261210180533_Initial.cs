using System;
using Microsoft.EntityFrameworkCore.Migrations;

#nullable disable

namespace EasyCert.Core.Data.Migrations;

/// <inheritdoc />
public partial class _20261210180533_Initial : Migration
{
    /// <inheritdoc />
    protected override void Up(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.CreateTable(
            name: "Agents",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", nullable: false),
                Hostname = table.Column<string>(type: "TEXT", nullable: false),
                Os = table.Column<string>(type: "TEXT", nullable: false),
                Version = table.Column<string>(type: "TEXT", nullable: false),
                State = table.Column<string>(type: "TEXT", nullable: false),
                ClientCertThumbprint = table.Column<string>(type: "TEXT", nullable: false),
                ClientCertNotAfter = table.Column<long>(type: "INTEGER", nullable: false),
                EnrolledAt = table.Column<long>(type: "INTEGER", nullable: false),
                ApprovedAt = table.Column<long>(type: "INTEGER", nullable: true),
                ApprovedBy = table.Column<string>(type: "TEXT", nullable: true),
                LastSeenAt = table.Column<long>(type: "INTEGER", nullable: true),
                LastSeenIp = table.Column<string>(type: "TEXT", nullable: true),
                ActionsJson = table.Column<string>(type: "TEXT", nullable: false),
                OfflineAlertSent = table.Column<bool>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Agents", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "AlertRecords",
            columns: table => new
            {
                Key = table.Column<string>(type: "TEXT", nullable: false),
                SentAt = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AlertRecords", x => x.Key);
            });

        migrationBuilder.CreateTable(
            name: "AuditEvents",
            columns: table => new
            {
                Id = table.Column<long>(type: "INTEGER", nullable: false)
                    .Annotation("Sqlite:Autoincrement", true),
                At = table.Column<long>(type: "INTEGER", nullable: false),
                Actor = table.Column<string>(type: "TEXT", nullable: false),
                Action = table.Column<string>(type: "TEXT", nullable: false),
                Target = table.Column<string>(type: "TEXT", nullable: false),
                Details = table.Column<string>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_AuditEvents", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "CaAccounts",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", nullable: false),
                DirectoryUrl = table.Column<string>(type: "TEXT", nullable: false),
                Email = table.Column<string>(type: "TEXT", nullable: true),
                EabKeyId = table.Column<string>(type: "TEXT", nullable: true),
                EabHmacKeyProtected = table.Column<string>(type: "TEXT", nullable: true),
                KeyAlgorithm = table.Column<string>(type: "TEXT", nullable: false),
                AccountKeyProtected = table.Column<string>(type: "TEXT", nullable: false),
                AccountUrl = table.Column<string>(type: "TEXT", nullable: true),
                CreatedAt = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_CaAccounts", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Domains",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", nullable: false),
                AcmeDnsSubdomain = table.Column<string>(type: "TEXT", nullable: false),
                AcmeDnsUsername = table.Column<string>(type: "TEXT", nullable: false),
                AcmeDnsPasswordProtected = table.Column<string>(type: "TEXT", nullable: false),
                AcmeDnsFullDomain = table.Column<string>(type: "TEXT", nullable: false),
                Delegation = table.Column<string>(type: "TEXT", nullable: false),
                DelegationMessage = table.Column<string>(type: "TEXT", nullable: true),
                LastCheckedAt = table.Column<long>(type: "INTEGER", nullable: true),
                CreatedAt = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Domains", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "EnrollmentTokens",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                TokenHash = table.Column<string>(type: "TEXT", nullable: false),
                Description = table.Column<string>(type: "TEXT", nullable: false),
                CreatedAt = table.Column<long>(type: "INTEGER", nullable: false),
                ExpiresAt = table.Column<long>(type: "INTEGER", nullable: false),
                UsedAt = table.Column<long>(type: "INTEGER", nullable: true),
                UsedByAgentId = table.Column<Guid>(type: "TEXT", nullable: true),
                CreatedBy = table.Column<string>(type: "TEXT", nullable: true)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_EnrollmentTokens", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "CertificateVersions",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                CertificateId = table.Column<Guid>(type: "TEXT", nullable: false),
                Thumbprint = table.Column<string>(type: "TEXT", nullable: false),
                Serial = table.Column<string>(type: "TEXT", nullable: false),
                Issuer = table.Column<string>(type: "TEXT", nullable: false),
                NotBefore = table.Column<long>(type: "INTEGER", nullable: false),
                NotAfter = table.Column<long>(type: "INTEGER", nullable: false),
                FullChainPem = table.Column<string>(type: "TEXT", nullable: false),
                PrivateKeyProtected = table.Column<string>(type: "TEXT", nullable: false),
                CreatedAt = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_CertificateVersions", x => x.Id);
            });

        migrationBuilder.CreateTable(
            name: "Certificates",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                Name = table.Column<string>(type: "TEXT", nullable: false),
                DnsNames = table.Column<string>(type: "TEXT", nullable: false),
                CaAccountId = table.Column<Guid>(type: "TEXT", nullable: false),
                KeyAlgorithm = table.Column<string>(type: "TEXT", nullable: false),
                RenewBeforeDays = table.Column<int>(type: "INTEGER", nullable: false),
                Enabled = table.Column<bool>(type: "INTEGER", nullable: false),
                Status = table.Column<string>(type: "TEXT", nullable: false),
                LastError = table.Column<string>(type: "TEXT", nullable: true),
                LastAttemptAt = table.Column<long>(type: "INTEGER", nullable: true),
                NextAttemptAt = table.Column<long>(type: "INTEGER", nullable: true),
                ConsecutiveFailures = table.Column<int>(type: "INTEGER", nullable: false),
                ForceRenewal = table.Column<bool>(type: "INTEGER", nullable: false),
                CurrentVersionId = table.Column<Guid>(type: "TEXT", nullable: true),
                CreatedAt = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Certificates", x => x.Id);
                table.ForeignKey(
                    name: "FK_Certificates_CaAccounts_CaAccountId",
                    column: x => x.CaAccountId,
                    principalTable: "CaAccounts",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Restrict);
                table.ForeignKey(
                    name: "FK_Certificates_CertificateVersions_CurrentVersionId",
                    column: x => x.CurrentVersionId,
                    principalTable: "CertificateVersions",
                    principalColumn: "Id");
            });

        migrationBuilder.CreateTable(
            name: "Deployments",
            columns: table => new
            {
                Id = table.Column<Guid>(type: "TEXT", nullable: false),
                AgentId = table.Column<Guid>(type: "TEXT", nullable: false),
                CertificateId = table.Column<Guid>(type: "TEXT", nullable: false),
                Action = table.Column<string>(type: "TEXT", nullable: false),
                InstalledThumbprint = table.Column<string>(type: "TEXT", nullable: true),
                LastReportedThumbprint = table.Column<string>(type: "TEXT", nullable: true),
                LastSuccess = table.Column<bool>(type: "INTEGER", nullable: true),
                LastMessage = table.Column<string>(type: "TEXT", nullable: true),
                LastResultAt = table.Column<long>(type: "INTEGER", nullable: true),
                FailureAlertedThumbprint = table.Column<string>(type: "TEXT", nullable: true),
                CreatedAt = table.Column<long>(type: "INTEGER", nullable: false)
            },
            constraints: table =>
            {
                table.PrimaryKey("PK_Deployments", x => x.Id);
                table.ForeignKey(
                    name: "FK_Deployments_Agents_AgentId",
                    column: x => x.AgentId,
                    principalTable: "Agents",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
                table.ForeignKey(
                    name: "FK_Deployments_Certificates_CertificateId",
                    column: x => x.CertificateId,
                    principalTable: "Certificates",
                    principalColumn: "Id",
                    onDelete: ReferentialAction.Cascade);
            });

        migrationBuilder.CreateIndex(
            name: "IX_Agents_ClientCertThumbprint",
            table: "Agents",
            column: "ClientCertThumbprint");

        migrationBuilder.CreateIndex(
            name: "IX_AuditEvents_At",
            table: "AuditEvents",
            column: "At");

        migrationBuilder.CreateIndex(
            name: "IX_CaAccounts_Name",
            table: "CaAccounts",
            column: "Name",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_CertificateVersions_CertificateId",
            table: "CertificateVersions",
            column: "CertificateId");

        migrationBuilder.CreateIndex(
            name: "IX_Certificates_CaAccountId",
            table: "Certificates",
            column: "CaAccountId");

        migrationBuilder.CreateIndex(
            name: "IX_Certificates_CurrentVersionId",
            table: "Certificates",
            column: "CurrentVersionId");

        migrationBuilder.CreateIndex(
            name: "IX_Certificates_Name",
            table: "Certificates",
            column: "Name",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_Deployments_AgentId_CertificateId_Action",
            table: "Deployments",
            columns: new[] { "AgentId", "CertificateId", "Action" },
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_Deployments_CertificateId",
            table: "Deployments",
            column: "CertificateId");

        migrationBuilder.CreateIndex(
            name: "IX_Domains_Name",
            table: "Domains",
            column: "Name",
            unique: true);

        migrationBuilder.CreateIndex(
            name: "IX_EnrollmentTokens_TokenHash",
            table: "EnrollmentTokens",
            column: "TokenHash",
            unique: true);

        migrationBuilder.AddForeignKey(
            name: "FK_CertificateVersions_Certificates_CertificateId",
            table: "CertificateVersions",
            column: "CertificateId",
            principalTable: "Certificates",
            principalColumn: "Id",
            onDelete: ReferentialAction.Cascade);
    }

    /// <inheritdoc />
    protected override void Down(MigrationBuilder migrationBuilder)
    {
        migrationBuilder.DropForeignKey(
            name: "FK_CertificateVersions_Certificates_CertificateId",
            table: "CertificateVersions");

        migrationBuilder.DropTable(
            name: "AlertRecords");

        migrationBuilder.DropTable(
            name: "AuditEvents");

        migrationBuilder.DropTable(
            name: "Deployments");

        migrationBuilder.DropTable(
            name: "Domains");

        migrationBuilder.DropTable(
            name: "EnrollmentTokens");

        migrationBuilder.DropTable(
            name: "Agents");

        migrationBuilder.DropTable(
            name: "Certificates");

        migrationBuilder.DropTable(
            name: "CaAccounts");

        migrationBuilder.DropTable(
            name: "CertificateVersions");
    }
}
