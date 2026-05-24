# osquery-zfs

An osquery extension that exposes ZFS on Linux (ZOL) metrics as SQL tables. Works with any ZFS pool and dataset hierarchy.

## Tables

| Table | Source | Description |
|---|---|---|
| `zfs_pool` | `zpool list` | Pool size, allocation, fragmentation, health |
| `zfs_dataset` | `zfs list` | Dataset usage, quotas, compression, mount points |
| `zfs_snapshot` | `zfs list -t snapshot` | Snapshot sizes and creation times |
| `zfs_arc` | `/proc/spl/kstat/zfs/arcstats` | ARC cache hit rates and memory usage |
| `zfs_vdev` | `zpool status` | Per-vdev state and error counts |

## Build

```bash
make build
```

Produces `osquery-zfs.ext` (Linux amd64).

## Install

```bash
make install
```

This copies the binary to `/opt/osquery/extensions/` with proper ownership.

Add to `/etc/osquery/extensions.load`:
```
/opt/osquery/extensions/osquery-zfs.ext
```

Add to `/etc/osquery/osquery.flags`:
```
--extensions_autoload=/etc/osquery/extensions.load
--extensions_timeout=10
--extensions_require=zfs
--disable_extensions=false
```

## Usage

### Pool overview

```sql
SELECT * FROM zfs_pool;
```

### Dataset usage for a pool

```sql
SELECT name, used, avail, compressratio, mountpoint
FROM zfs_dataset WHERE name LIKE 'rpool/data/%';
```

### Snapshots for a dataset

```sql
SELECT snap_name, used, refer, creation
FROM zfs_snapshot WHERE dataset = 'rpool/data/subvol-115-disk-0';
```

### ARC cache performance

```sql
SELECT hits, misses, hit_ratio, size, c_max FROM zfs_arc;
```

### Vdev health and errors

```sql
SELECT vdev_name, vdev_type, parent_vdev, state, read_errors, write_errors, checksum_errors
FROM zfs_vdev WHERE pool = 'rpool';
```

### Combined with osquery-cgroup (container memory + ZFS storage)

```sql
SELECT
  m.cgroup_name AS vmid,
  m.memory_usage_pct,
  d.used AS disk_used,
  d.avail AS disk_avail,
  d.compressratio
FROM cgroup_memory m
JOIN zfs_dataset d ON d.name = 'rpool/data/subvol-' || m.cgroup_name || '-disk-0'
WHERE m.path LIKE '/sys/fs/cgroup/lxc/%';
```

## Constraints

Each table accepts WHERE constraints to narrow queries:

- `zfs_pool`: `name` (= or LIKE)
- `zfs_dataset`: `name` (= or LIKE)
- `zfs_snapshot`: `dataset` (= or LIKE)
- `zfs_arc`: no constraints (single global row)
- `zfs_vdev`: `pool` (= or LIKE)

## Testing with osqueryi

```bash
osqueryi \
  --extension /opt/osquery/extensions/osquery-zfs.ext \
  --extensions_timeout 10 \
  --extensions_require zfs
```

The `--extensions_require` flag is essential -- it makes osquery wait for the extension to register before executing queries.

## Column Reference

### zfs_pool

| Column | Type | Description |
|---|---|---|
| name | TEXT | Pool name |
| size | BIGINT | Total size (bytes) |
| alloc | BIGINT | Allocated space (bytes) |
| free | BIGINT | Free space (bytes) |
| frag | BIGINT | Fragmentation (0-100) |
| cap | BIGINT | Capacity (0-100) |
| dedup | TEXT | Dedup ratio |
| health | TEXT | Pool health status |

### zfs_dataset

| Column | Type | Description |
|---|---|---|
| name | TEXT | Full dataset name |
| pool | TEXT | Pool name (derived) |
| type | TEXT | `filesystem` or `volume` |
| used | BIGINT | Used space (bytes) |
| avail | BIGINT | Available space (bytes) |
| refer | BIGINT | Referenced space (bytes) |
| quota | BIGINT | Quota (bytes, 0 if none) |
| reservation | BIGINT | Reservation (bytes, 0 if none) |
| compressratio | TEXT | Compression ratio |
| mountpoint | TEXT | Mount point |
| usedbysnapshots | BIGINT | Space used by snapshots (bytes) |
| usedbydataset | BIGINT | Space used by dataset (bytes) |
| usedbychildren | BIGINT | Space used by children (bytes) |

### zfs_snapshot

| Column | Type | Description |
|---|---|---|
| name | TEXT | Full snapshot name |
| dataset | TEXT | Parent dataset name |
| snap_name | TEXT | Snapshot short name |
| used | BIGINT | Space consumed (bytes) |
| refer | BIGINT | Referenced data (bytes) |
| creation | BIGINT | Creation time (Unix epoch) |

### zfs_arc

| Column | Type | Description |
|---|---|---|
| hits | BIGINT | Total ARC hits |
| misses | BIGINT | Total ARC misses |
| hit_ratio | TEXT | Hit ratio (0-1) |
| size | BIGINT | Current ARC size (bytes) |
| c_min | BIGINT | Minimum target size |
| c_max | BIGINT | Maximum target size |
| c | BIGINT | Current target size |
| mru_hits | BIGINT | MRU cache hits |
| mru_size | BIGINT | MRU ghost size |
| mfu_hits | BIGINT | MFU cache hits |
| mfu_size | BIGINT | MFU ghost size |
| demand_data_hits | BIGINT | Demand data hits |
| demand_data_misses | BIGINT | Demand data misses |
| prefetch_data_hits | BIGINT | Prefetch data hits |
| prefetch_data_misses | BIGINT | Prefetch data misses |
| demand_metadata_hits | BIGINT | Demand metadata hits |
| demand_metadata_misses | BIGINT | Demand metadata misses |
| l2_hits | BIGINT | L2ARC hits |
| l2_misses | BIGINT | L2ARC misses |
| l2_size | BIGINT | L2ARC size (bytes) |
| memory_throttle_count | BIGINT | Memory throttle events |
| evict_l2_eligible | BIGINT | L2ARC eviction eligible (bytes) |

### zfs_vdev

| Column | Type | Description |
|---|---|---|
| pool | TEXT | Pool name |
| vdev_name | TEXT | Vdev name |
| vdev_type | TEXT | `disk`, `mirror`, `raidz1`, etc. |
| parent_vdev | TEXT | Parent vdev (empty for top-level) |
| state | TEXT | ONLINE, DEGRADED, FAULTED, etc. |
| read_errors | BIGINT | Cumulative read errors |
| write_errors | BIGINT | Cumulative write errors |
| checksum_errors | BIGINT | Cumulative checksum errors |

## License

Apache 2.0
