using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Monitoring.Server.Data;

#nullable disable

namespace Monitoring.Server.Migrations
{
    [DbContext(typeof(MonitoringDbContext))]
    [Migration("20261213120000_AddUsersTable")]
    partial class AddUsersTable
    {
        protected override void BuildTargetModel(ModelBuilder modelBuilder)
        {
            var snapshot = new MonitoringDbContextModelSnapshot();
            typeof(MonitoringDbContextModelSnapshot)
                .GetMethod("BuildModel", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                .Invoke(snapshot, new object[] { modelBuilder });
        }
    }
}
