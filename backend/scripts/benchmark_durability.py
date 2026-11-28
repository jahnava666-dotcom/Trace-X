import time
import sqlite3
from pathlib import Path

BENCHMARK_DB = Path(__file__).resolve().parent.parent / "data" / "benchmark_durability.db"

def run_benchmark(sync_mode: str, iterations: int = 100):
    if BENCHMARK_DB.exists():
        BENCHMARK_DB.unlink()
    for ext in ["-wal", "-shm"]:
        p = Path(str(BENCHMARK_DB) + ext)
        if p.exists():
            p.unlink()

    conn = sqlite3.connect(str(BENCHMARK_DB))
    cursor = conn.cursor()
    cursor.execute("PRAGMA journal_mode=WAL")
    cursor.execute(f"PRAGMA synchronous={sync_mode}")
    cursor.execute("CREATE TABLE benchmark (id INTEGER PRIMARY KEY, seq INTEGER, hash TEXT, payload TEXT)")
    conn.commit()

    start_time = time.perf_counter()
    for i in range(iterations):
        cursor.execute("BEGIN IMMEDIATE")
        cursor.execute(
            "INSERT INTO benchmark (seq, hash, payload) VALUES (?, ?, ?)",
            (i + 1, f"hash_{i:04d}", f"custody_payload_data_{i}")
        )
        conn.commit()

    total_time = time.perf_counter() - start_time
    tps = iterations / total_time
    avg_latency_ms = (total_time / iterations) * 1000.0

    conn.close()

    if BENCHMARK_DB.exists():
        BENCHMARK_DB.unlink()
    for ext in ["-wal", "-shm"]:
        p = Path(str(BENCHMARK_DB) + ext)
        if p.exists():
            p.unlink()

    return total_time, tps, avg_latency_ms

if __name__ == "__main__":
    print("=" * 60)
    print("SQLITE DURABILITY & PERFORMANCE BENCHMARK (100 Transactions)")
    print("=" * 60)

    t_norm, tps_norm, lat_norm = run_benchmark("NORMAL", 100)
    print(f"[PRAGMA synchronous=NORMAL]")
    print(f"  Total Time:   {t_norm:.4f} s")
    print(f"  Throughput:   {tps_norm:.2f} transactions/sec")
    print(f"  Avg Latency:  {lat_norm:.2f} ms/transaction\n")

    t_full, tps_full, lat_full = run_benchmark("FULL", 100)
    print(f"[PRAGMA synchronous=FULL]")
    print(f"  Total Time:   {t_full:.4f} s")
    print(f"  Throughput:   {tps_full:.2f} transactions/sec")
    print(f"  Avg Latency:  {lat_full:.2f} ms/transaction\n")

    print(f"Ratio (FULL latency / NORMAL latency): {lat_full / lat_norm:.2f}x")
    print("=" * 60)
