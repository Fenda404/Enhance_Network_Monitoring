
using Microsoft.EntityFrameworkCore;
using Monitoring.Server.Entities;

namespace Monitoring.Server.Data
{
    public class MonitoringDbContext : DbContext
    {
        public MonitoringDbContext(
            DbContextOptions<MonitoringDbContext> options)
            : base(options)
        {
        }

        // ==========================================
        // DATABASE TABLES
        // ==========================================

        public DbSet<AgentEntity> Agents => Set<AgentEntity>();

        public DbSet<MetricEntity> Metrics => Set<MetricEntity>();

        public DbSet<AgentDiskEntity> AgentDisks =>
            Set<AgentDiskEntity>();

        public DbSet<AgentServiceEntity> AgentServices =>
            Set<AgentServiceEntity>();

        public DbSet<AlertEntity> Alerts => Set<AlertEntity>();

        public DbSet<AgentSessionEntity> AgentSessions =>
            Set<AgentSessionEntity>();

        public DbSet<AuditLogEntity> AuditLogs => Set<AuditLogEntity>();

        public DbSet<UserEntity> Users => Set<UserEntity>();

        // ==========================================
        // ENTITY CONFIGURATIONS
        // ==========================================

        protected override void OnModelCreating(
            ModelBuilder modelBuilder)
        {
            base.OnModelCreating(modelBuilder);

            // ======================================
            // 1. AGENT ENTITY
            // ======================================

            modelBuilder.Entity<AgentEntity>(entity =>
            {
                entity.ToTable("Agents");

                entity.HasKey(e => e.AgentId);

                entity.Property(e => e.AgentId)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.Hostname)
                    .HasMaxLength(255)
                    .IsRequired();

                entity.Property(e => e.IpAddress)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.OperatingSystem)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.OsVersion)
                    .HasMaxLength(255)
                    .IsRequired();

                entity.Property(e => e.LastTopProcessesJson).HasColumnType("text").IsRequired();
                entity.Property(e => e.LastNetworkInterfacesJson).HasColumnType("text").IsRequired();

                entity.Property(e => e.CurrentSessionId)
                    .HasMaxLength(100)
                    .IsRequired(false);

                entity.HasIndex(e => e.IsOnline);

                entity.HasIndex(e => e.LastSeen);
            });

            // ======================================
            // 2. METRIC ENTITY
            // ======================================

            modelBuilder.Entity<MetricEntity>(entity =>
            {
                entity.ToTable("Metrics");

                entity.HasKey(e => e.Id);

                entity.Property(e => e.AgentId)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.DiskPath)
                    .HasMaxLength(500)
                    .IsRequired();

                entity.Property(e => e.TopProcessesJson)
                    .HasColumnType("text")
                    .IsRequired();

                entity.HasIndex(e => new
                {
                    e.AgentId,
                    e.Timestamp
                });

                entity.HasOne(e => e.Agent)
                    .WithMany(a => a.Metrics)
                    .HasForeignKey(e => e.AgentId)
                    .OnDelete(DeleteBehavior.Cascade);
            });

            // ======================================
            // 3. AGENT DISK ENTITY
            // ======================================

            modelBuilder.Entity<AgentDiskEntity>(entity =>
            {
                entity.ToTable("AgentDisks");

                entity.HasKey(e => e.Id);

                entity.Property(e => e.AgentId)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.Path)
                    .HasMaxLength(500)
                    .IsRequired();

                entity.Property(e => e.Device)
                    .HasMaxLength(500)
                    .IsRequired();

                entity.HasIndex(e => new
                {
                    e.AgentId,
                    e.Path
                })
                .IsUnique();

                entity.HasOne(e => e.Agent)
                    .WithMany(a => a.Disks)
                    .HasForeignKey(e => e.AgentId)
                    .OnDelete(DeleteBehavior.Cascade);
            });

            // ======================================
            // 4. AGENT SERVICE ENTITY
            // ======================================

            modelBuilder.Entity<AgentServiceEntity>(entity =>
            {
                entity.ToTable("AgentServices");

                entity.HasKey(e => e.Id);

                entity.Property(e => e.AgentId)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.Name)
                    .HasMaxLength(200)
                    .IsRequired();

                entity.Property(e => e.Host)
                    .HasMaxLength(255)
                    .IsRequired();

                entity.Property(e => e.Status)
                    .HasMaxLength(30)
                    .IsRequired();

                entity.HasIndex(e => new
                {
                    e.AgentId,
                    e.Name,
                    e.Host,
                    e.Port
                })
                .IsUnique();

                entity.HasOne(e => e.Agent)
                    .WithMany(a => a.Services)
                    .HasForeignKey(e => e.AgentId)
                    .OnDelete(DeleteBehavior.Cascade);
            });

            // ======================================
            // 5. ALERT ENTITY
            // ======================================
            // Alerts
            modelBuilder.Entity<AlertEntity>(entity =>
            {
                entity.ToTable("Alerts");

                entity.HasKey(e => e.Id);

                entity.Property(e => e.AgentId)
                    .HasMaxLength(100)
                    .IsRequired(false);

                entity.Property(e => e.AlertType)
                    .HasMaxLength(50)
                    .IsRequired();

                entity.Property(e => e.Severity)
                    .HasMaxLength(30)
                    .IsRequired();

                entity.Property(e => e.Message)
                    .HasMaxLength(2000)
                    .IsRequired();

                entity.Property(e => e.ResourceKey)
                    .HasMaxLength(500)
                    .IsRequired(false);

                entity.Property(e => e.CreatedAt)
                    .IsRequired();

                entity.Property(e => e.IsResolved)
                    .IsRequired();

                entity.Property(e => e.ResolvedAt)
                    .IsRequired(false);

                // Tìm kiếm cảnh báo theo Agent và thời gian.
                entity.HasIndex(e => new
                {
                    e.AgentId,
                    e.CreatedAt
                });

                // Lọc cảnh báo chưa giải quyết.
                entity.HasIndex(e => e.IsResolved);

                // Tìm cảnh báo theo tài nguyên.
                entity.HasIndex(e => new
                {
                    e.AgentId,
                    e.AlertType,
                    e.ResourceKey,
                    e.IsResolved
                });

                // Quan hệ với Agent.
                entity.HasOne(e => e.Agent)
                    .WithMany(a => a.Alerts)
                    .HasForeignKey(e => e.AgentId)
                    .OnDelete(DeleteBehavior.SetNull);
            });

            // ======================================
            // 7. AUDIT LOG ENTITY
            // ======================================
            modelBuilder.Entity<AuditLogEntity>(entity =>
            {
                entity.ToTable("AuditLogs");
                entity.HasKey(e => e.Id);
                entity.Property(e => e.Actor).HasMaxLength(100).IsRequired();
                entity.Property(e => e.Action).HasMaxLength(100).IsRequired();
                entity.Property(e => e.EntityType).HasMaxLength(100).IsRequired();
                entity.Property(e => e.EntityId).HasMaxLength(150).IsRequired();
                entity.Property(e => e.Details).HasMaxLength(2000).IsRequired();
                entity.HasIndex(e => e.CreatedAt);
                entity.HasIndex(e => new { e.EntityType, e.EntityId });
            });

            // ======================================
            // 6. AGENT SESSION ENTITY
            // ======================================

            modelBuilder.Entity<AgentSessionEntity>(entity =>
            {
                entity.ToTable("AgentSessions");

                // Composite Primary Key
                entity.HasKey(e => new
                {
                    e.AgentId,
                    e.SessionId
                });

                entity.Property(e => e.AgentId)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.SessionId)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.LastSequence)
                    .IsRequired();

                entity.Property(e => e.StartedAt)
                    .IsRequired();

                entity.Property(e => e.LastSeen)
                    .IsRequired();

                entity.HasIndex(e => new
                {
                    e.AgentId,
                    e.LastSeen
                });

                entity.HasOne(e => e.Agent)
                    .WithMany(a => a.Sessions)
                    .HasForeignKey(e => e.AgentId)
                    .OnDelete(DeleteBehavior.Cascade);
            });

            modelBuilder.Entity<UserEntity>(entity =>
            {
                entity.ToTable("Users");

                entity.HasKey(e => e.Id);

                entity.Property(e => e.Username)
                    .HasMaxLength(100)
                    .IsRequired();

                entity.Property(e => e.PasswordHash)
                    .HasMaxLength(256)
                    .IsRequired();

                entity.Property(e => e.Role)
                    .HasMaxLength(32)
                    .IsRequired();

                entity.Property(e => e.IsActive)
                    .IsRequired();

                entity.Property(e => e.CreatedAtUtc)
                    .IsRequired();

                entity.HasIndex(e => e.Username)
                    .IsUnique();
            });
        }
    }
}
