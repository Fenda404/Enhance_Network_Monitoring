
using System;
using System.IO;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.Extensions.Configuration;

namespace Monitoring.Server.Data
{
    public class MonitoringDbContextFactory
        : IDesignTimeDbContextFactory<MonitoringDbContext>
    {
        public MonitoringDbContext CreateDbContext(string[] args)
        {
            // Tìm thư mục chứa appsettings.json
            string configDirectory = FindAppSettingsDirectory();

            // Đọc cấu hình
            IConfiguration configuration = new ConfigurationBuilder()
                .SetBasePath(configDirectory)
                .AddJsonFile(
                    "appsettings.json",
                    optional: false,
                    reloadOnChange: false)
                .AddEnvironmentVariables()
                .Build();

            // Lấy connection string
            string? connectionString =
                configuration.GetConnectionString("DefaultConnection");

            if (string.IsNullOrWhiteSpace(connectionString))
            {
                throw new InvalidOperationException(
                    "Connection string 'DefaultConnection' was not found.");
            }

            // Cấu hình PostgreSQL
            var optionsBuilder =
                new DbContextOptionsBuilder<MonitoringDbContext>();

            optionsBuilder.UseNpgsql(connectionString);

            // Khởi tạo DbContext
            return new MonitoringDbContext(optionsBuilder.Options);
        }

        private static string FindAppSettingsDirectory()
        {
            string[] startPaths =
            {
                AppContext.BaseDirectory,
                Directory.GetCurrentDirectory()
            };

            foreach (string startPath in startPaths)
            {
                DirectoryInfo? directory =
                    new DirectoryInfo(startPath);

                while (directory != null)
                {
                    string configFile = Path.Combine(
                        directory.FullName,
                        "appsettings.json");

                    if (File.Exists(configFile))
                    {
                        return directory.FullName;
                    }

                    directory = directory.Parent;
                }
            }

            throw new FileNotFoundException(
                "Cannot locate appsettings.json for Monitoring.Server.");
        }
    }
}
