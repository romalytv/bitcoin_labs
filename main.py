from block_stats import parse_block, print_report
import sys

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Використання: python main.py block.hex [висота]")
        sys.exit(1)

    hex_file = sys.argv[1]
    height   = sys.argv[2] if len(sys.argv) >= 3 else "?"

    with open(hex_file, "r") as f:
        hex_str = f.read().strip()

    raw = bytes.fromhex(hex_str)
    block_hash, tx_count, scripts = parse_block(raw)
    print_report(height, block_hash, tx_count, scripts)