using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Storage.ValueConversion;

namespace EasyCert.Core.Data;

public sealed class CoreDbContext(DbContextOptions<CoreDbContext> options) : DbContext(options)
{
    public DbSet<CaAccount> CaAccounts => Set<CaAccount>();
    public DbSet<Domain> Domains => Set<Domain>();
    public DbSet<ManagedCertificate> Certificates => Set<ManagedCertificate>();
    public DbSet<CertificateVersion> CertificateVersions => Set<CertificateVersion>();
    public DbSet<Agent> Agents => Set<Agent>();
    public DbSet<EnrollmentToken> EnrollmentTokens => Set<EnrollmentToken>();
    public DbSet<Deployment> Deployments => Set<Deployment>();
    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();
    public DbSet<AlertRecord> AlertRecords => Set<AlertRecord>();
    public DbSet<NotificationSettings> NotificationSettings => Set<NotificationSettings>();

    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder)
    {
        // SQLite cannot order or compare DateTimeOffset natively; store UTC ticks instead.
        configurationBuilder.Properties<DateTimeOffset>().HaveConversion<DateTimeOffsetToBinaryConverter>();
        configurationBuilder.Properties<DateTimeOffset?>().HaveConversion<DateTimeOffsetToBinaryConverter>();
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        var b = modelBuilder;
        b.Entity<CaAccount>().HasIndex(x => x.Name).IsUnique();
        b.Entity<Domain>().HasIndex(x => x.Name).IsUnique();
        b.Entity<Domain>().Property(x => x.Delegation).HasConversion<string>();

        var listConverter = new ValueConverter<List<string>, string>(
            v => JsonSerializer.Serialize(v, JsonSerializerOptions.Default),
            v => JsonSerializer.Deserialize<List<string>>(v, JsonSerializerOptions.Default) ?? new List<string>());
        var listComparer = new ValueComparer<List<string>>(
            (a, c) => a!.SequenceEqual(c!),
            v => v.Aggregate(0, (h, s) => HashCode.Combine(h, s.GetHashCode(StringComparison.Ordinal))),
            v => v.ToList());

        b.Entity<ManagedCertificate>(e =>
        {
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.Status).HasConversion<string>();
            e.Property(x => x.Source).HasConversion<string>();
            e.Property(x => x.DnsNames).HasConversion(listConverter, listComparer);
            e.HasOne(x => x.CaAccount).WithMany().HasForeignKey(x => x.CaAccountId).OnDelete(DeleteBehavior.Restrict);
            e.HasMany(x => x.Versions).WithOne(v => v.Certificate).HasForeignKey(v => v.CertificateId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne(x => x.CurrentVersion).WithMany().HasForeignKey(x => x.CurrentVersionId).OnDelete(DeleteBehavior.NoAction);
        });

        b.Entity<CertificateVersion>().Property(x => x.Source).HasConversion<string>();

        b.Entity<Agent>(e =>
        {
            e.Property(x => x.State).HasConversion<string>();
            e.HasIndex(x => x.ClientCertThumbprint);
        });

        b.Entity<EnrollmentToken>().HasIndex(x => x.TokenHash).IsUnique();

        b.Entity<Deployment>(e =>
        {
            e.HasOne(x => x.Agent).WithMany(a => a.Deployments).HasForeignKey(x => x.AgentId).OnDelete(DeleteBehavior.Cascade);
            e.HasOne(x => x.Certificate).WithMany(c => c.Deployments).HasForeignKey(x => x.CertificateId).OnDelete(DeleteBehavior.Cascade);
            e.HasIndex(x => new { x.AgentId, x.CertificateId }).IsUnique();
        });

        b.Entity<AuditEvent>().HasIndex(x => x.At);
        b.Entity<AlertRecord>().HasKey(x => x.Key);
        b.Entity<NotificationSettings>(e =>
        {
            e.Property(x => x.Id).ValueGeneratedNever();
            e.Property(x => x.Recipients).HasConversion(listConverter, listComparer);
        });
    }
}
