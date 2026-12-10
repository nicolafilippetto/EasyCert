using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace EasyCert.Core.Data;

/// <summary>Used only by "dotnet ef" to create migrations.</summary>
internal sealed class DesignTimeFactory : IDesignTimeDbContextFactory<CoreDbContext>
{
    public CoreDbContext CreateDbContext(string[] args)
        => new(new DbContextOptionsBuilder<CoreDbContext>().UseSqlite("Data Source=design.db").Options);
}
