"""Comprehensive unit and CLI tests for `htp-chain` Blockchain Forensics & On-Chain DFIR."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from htp import __version__
from htp.chain import (
    BTC_BASE58_ALPHABET,
    MAX_UINT256,
    audit_smart_contract,
    classify_blockchain_indicators,
    cli,
    decode_evm_calldata,
    scan_wallet_artifacts,
    trace_transaction_graph,
)
from htp.kb import CATEGORIES, get_entry, init_kb, search_kb
from htp.manifests import find_repo_root


def _b58_encode(data: bytes, alphabet: str) -> str:
    """Encode raw bytes in Base58 for synthetic test-vector generation."""
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(alphabet[rem])
    for byte in data:
        if byte == 0:
            chars.append(alphabet[0])
        else:
            break
    return "".join(reversed(chars))


def _synthetic_wif(seed_byte: int = 0x42) -> str:
    """Build a synthetic Base58Check WIF string dynamically for redaction tests."""
    payload = b"\x80" + bytes([seed_byte]) * 32 + b"\x01"
    chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return _b58_encode(payload + chk, BTC_BASE58_ALPHABET)


def test_classify_multichain_and_checksums(tmp_path: Path) -> None:
    sample_text = "\n".join(
        [
            "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",  # valid EIP-55
            "0xd8da6BF26964aF9D7eEd9e03E53415D37aA96045",  # corrupted EIP-55 case
            "0x" + "ab" * 20,  # lowercase EVM address
            "0x" + "cd" * 32,  # EVM tx hash
            "ef" * 32,  # raw 64-hex BTC/XRPL tx hash
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",  # valid BTC P2PKH
            "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",  # valid BTC P2SH
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb",  # corrupted BTC Base58Check checksum
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",  # valid BTC Bech32 v0
            "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",  # valid BTC Taproot Bech32m
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5",  # corrupted Bech32
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",  # valid XRPL classic
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTj",  # corrupted XRPL checksum
            "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",  # valid Solana pubkey
            "11111111111111111111111111111111",  # Solana system program
            "vitalik.eth",  # ENS
        ]
    )

    report = classify_blockchain_indicators(sample_text)
    assert report["version"] == __version__
    assert report["read_only"] is True
    assert report["matched_count"] == 16
    assert report["valid_count"] == 12
    assert report["invalid_count"] == 4

    by_val = {item["value"]: item for item in report["indicators"]}
    assert by_val["0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"]["checksum_valid"] is True
    assert by_val["0xd8da6BF26964aF9D7eEd9e03E53415D37aA96045"]["valid"] is False
    assert by_val["0xd8da6BF26964aF9D7eEd9e03E53415D37aA96045"]["checksum_valid"] is False
    assert by_val["0x" + "cd" * 32]["indicator_type"] == "tx_hash"
    assert by_val["ef" * 32]["indicator_type"] == "tx_hash"

    assert by_val["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"]["valid"] is True
    assert by_val["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"]["checksum_valid"] is True
    assert by_val["3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"]["valid"] is True
    assert by_val["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"]["valid"] is False
    assert by_val["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb"]["checksum_valid"] is False

    assert by_val["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"]["valid"] is True
    assert by_val["bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"]["valid"] is True
    assert by_val["bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5"]["valid"] is False

    assert by_val["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"]["chain"] == "xrpl"
    assert by_val["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"]["valid"] is True
    assert by_val["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"]["checksum_valid"] is True
    assert by_val["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTj"]["chain"] == "xrpl"
    assert by_val["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTj"]["valid"] is False
    assert by_val["rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTj"]["checksum_valid"] is False

    assert by_val["TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"]["chain"] == "solana"
    assert by_val["11111111111111111111111111111111"]["chain"] == "solana"
    assert by_val["vitalik.eth"]["indicator_type"] == "ens_name"

    ind_file = tmp_path / "indicators.txt"
    ind_file.write_text(sample_text, encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(cli, ["classify", str(ind_file), "--json"])
    assert res.exit_code == 0, res.output
    cli_data = json.loads(res.output)
    assert cli_data["matched_count"] == 16


def test_trace_transaction_graph_peel_taint_and_formats(tmp_path: Path) -> None:
    txs = [
        # Watchlisted origin -> peel chain (100 -> 90 -> 80 -> 70) + peel offshoots
        {
            "from": "0xbad0000000000000000000000000000000000001",
            "to": "0xhop1000000000000000000000000000000000001",
            "amount": 100.0,
            "asset": "ETH",
            "tx_hash": "0xtx1",
            "timestamp": "2026-01-01T00:00:00Z",
            "chain": "ethereum-evm",
        },
        {
            "from": "0xhop1000000000000000000000000000000000001",
            "to": "0xhop2000000000000000000000000000000000002",
            "amount": 90.0,
            "asset": "ETH",
            "tx_hash": "0xtx2",
            "timestamp": "2026-01-01T00:02:00Z",
            "chain": "ethereum-evm",
        },
        {
            "from": "0xhop1000000000000000000000000000000000001",
            "to": "0xpeel000000000000000000000000000000000001",
            "amount": 10.0,
            "asset": "ETH",
            "tx_hash": "0xtx2p",
            "timestamp": "2026-01-01T00:02:10Z",
            "chain": "ethereum-evm",
        },
        {
            "from": "0xhop2000000000000000000000000000000000002",
            "to": "0xhop3000000000000000000000000000000000003",
            "amount": 80.0,
            "asset": "ETH",
            "tx_hash": "0xtx3",
            "timestamp": "2026-01-01T00:04:00Z",
            "chain": "ethereum-evm",
        },
        {
            "from": "0xhop3000000000000000000000000000000000003",
            "to": "0xhop4000000000000000000000000000000000004",
            "amount": 70.0,
            "asset": "ETH",
            "tx_hash": "0xtx4",
            "timestamp": "2026-01-01T00:06:00Z",
            "chain": "ethereum-evm",
        },
        # Fan-out / smurfing burst from 0xsmurf
        {
            "from": "0xsmurf0000000000000000000000000000000001",
            "to": "0xmule10000000000000000000000000000000001",
            "amount": 5.0,
            "asset": "USDC",
            "tx_hash": "0xtxs1",
            "timestamp": "2026-01-01T01:00:00Z",
        },
        {
            "from": "0xsmurf0000000000000000000000000000000001",
            "to": "0xmule20000000000000000000000000000000002",
            "amount": 5.0,
            "asset": "USDC",
            "tx_hash": "0xtxs2",
            "timestamp": "2026-01-01T01:05:00Z",
        },
        {
            "from": "0xsmurf0000000000000000000000000000000001",
            "to": "0xmule30000000000000000000000000000000003",
            "amount": 5.0,
            "asset": "USDC",
            "tx_hash": "0xtxs3",
            "timestamp": "2026-01-01T01:10:00Z",
        },
        # Circular wash loop: washA -> washB -> washC -> washA
        {
            "from": "0xwasha0000000000000000000000000000000001",
            "to": "0xwashb0000000000000000000000000000000002",
            "amount": 25.0,
            "asset": "DAI",
            "tx_hash": "0xtxw1",
            "timestamp": "2026-01-01T02:00:00Z",
        },
        {
            "from": "0xwashb0000000000000000000000000000000002",
            "to": "0xwashc0000000000000000000000000000000003",
            "amount": 25.0,
            "asset": "DAI",
            "tx_hash": "0xtxw2",
            "timestamp": "2026-01-01T02:01:00Z",
        },
        {
            "from": "0xwashc0000000000000000000000000000000003",
            "to": "0xwasha0000000000000000000000000000000001",
            "amount": 25.0,
            "asset": "DAI",
            "tx_hash": "0xtxw3",
            "timestamp": "2026-01-01T02:02:00Z",
        },
    ]

    jsonl_path = tmp_path / "flows.jsonl"
    jsonl_path.write_text("\n".join(json.dumps(t) for t in txs) + "\n", encoding="utf-8")

    json_path = tmp_path / "flows.json"
    json_path.write_text(json.dumps(txs), encoding="utf-8")

    csv_path = tmp_path / "flows.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["from", "to", "amount", "asset", "tx_hash", "timestamp", "chain"],
        )
        writer.writeheader()
        for row in txs:
            writer.writerow({**row, "chain": row.get("chain", "ethereum-evm")})

    wl_path = tmp_path / "watchlist.txt"
    wl_path.write_text("0xbad0000000000000000000000000000000000001,DrainerOrigin\n", encoding="utf-8")

    for fmt_path in (jsonl_path, json_path, csv_path):
        report = trace_transaction_graph(fmt_path, watchlist_path=wl_path)
        assert report["transaction_count"] == len(txs)
        assert report["risk_level"] == "CRITICAL"

        addr_map = {a["address"]: a for a in report["addresses"]}
        assert addr_map["0xhop1000000000000000000000000000000000001"]["inflow_total"] == 100.0
        assert addr_map["0xhop1000000000000000000000000000000000001"]["outflow_total"] == 100.0
        assert addr_map["0xhop1000000000000000000000000000000000001"]["net_flow"] == 0.0

        assert len(report["patterns"]["peel_chains"]) >= 1
        assert report["patterns"]["peel_chains"][0]["hops"] >= 3
        assert len(report["patterns"]["fan_out_bursts"]) == 1
        assert report["patterns"]["fan_out_bursts"][0]["recipient_count"] == 3
        assert len(report["patterns"]["rapid_passthroughs"]) >= 2
        assert len(report["patterns"]["circular_wash_loops"]) == 1
        assert report["patterns"]["circular_wash_loops"][0]["length"] == 3

        taint = report["taint_propagation"]
        assert "0xbad0000000000000000000000000000000000001" in taint["hop_0_addresses"]
        assert "0xhop1000000000000000000000000000000000001" in taint["hop_1_addresses"]
        assert "0xhop2000000000000000000000000000000000002" in taint["hop_2_addresses"]
        assert "0xpeel000000000000000000000000000000000001" in taint["hop_2_addresses"]
        assert report["mermaid_flowchart"].startswith("flowchart LR")

    runner = CliRunner()
    res = runner.invoke(cli, ["trace", str(csv_path), "--watchlist", str(wl_path), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["transaction_count"] == len(txs)


def test_decode_evm_calldata_selectors_and_drainers() -> None:
    spender_word = "0000000000000000000000001111111111111111111111111111111111111111"
    unlimited_word = "f" * 64
    approve_unlimited = "0x095ea7b3" + spender_word + unlimited_word

    res_approve = decode_evm_calldata(approve_unlimited)
    assert res_approve["function_name"] == "approve"
    assert res_approve["drainer_risk"] is True
    assert res_approve["risk_level"] == "CRITICAL"
    assert res_approve["params"][1]["value"] == MAX_UINT256
    assert any(f["rule_id"] == "HTP-CHAIN-DRAIN-001" for f in res_approve["findings"])

    true_word = "0" * 63 + "1"
    set_all_true = "0xa22cb465" + spender_word + true_word
    res_nft = decode_evm_calldata(set_all_true)
    assert res_nft["function_name"] == "setApprovalForAll"
    assert res_nft["drainer_risk"] is True
    assert res_nft["risk_level"] == "CRITICAL"
    assert res_nft["params"][1]["value"] is True
    assert any(f["rule_id"] == "HTP-CHAIN-DRAIN-002" for f in res_nft["findings"])

    upgrade_call = "0x3659cfe6" + spender_word
    res_upgrade = decode_evm_calldata(upgrade_call)
    assert res_upgrade["function_name"] == "upgradeTo"
    assert res_upgrade["risk_level"] == "HIGH"

    amt_word = "0" * 62 + "64"  # 100
    assert decode_evm_calldata("0xa9059cbb" + spender_word + amt_word)["function_name"] == "transfer"
    assert decode_evm_calldata("0x23b872dd" + spender_word + spender_word + amt_word)["function_name"] == "transferFrom"
    assert decode_evm_calldata("0x42842e0e" + spender_word + spender_word + amt_word)["function_name"] == "safeTransferFrom"
    assert decode_evm_calldata("0xd0e30db0")["function_name"] == "deposit"
    assert decode_evm_calldata("0x2e1a7d4d" + amt_word)["function_name"] == "withdraw"

    with pytest.raises(ValueError):
        decode_evm_calldata("0x123")

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["decode-calldata", approve_unlimited, "--json"])
    assert cli_res.exit_code == 0, cli_res.output
    assert json.loads(cli_res.output)["drainer_risk"] is True


def test_audit_smart_contract_detects_vulns_and_clean(tmp_path: Path) -> None:
    vuln_sol = tmp_path / "DrainerToken.sol"
    vuln_sol.write_text(
        """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Comment mentioning tx.origin and selfdestruct should not trigger.
contract DrainerToken {
    address public owner;
    mapping(address => uint256) public balances;
    mapping(address => bool) public isBlacklisted;
    uint256 public sellFee = 5;

    function withdrawAll() external {
        require(tx.origin == owner, "not owner");
        uint256 bal = balances[msg.sender];
        (bool ok, ) = msg.sender.call{value: bal}("");
        balances[msg.sender] = 0;
        require(ok);
    }

    function forwardCall(address target, bytes calldata data) external {
        target.delegatecall(data);
        target.call(data);
    }

    function mint(address to, uint256 amt) external {
        _mint(to, amt);
    }

    function setSellFee(uint256 newFee) external {
        sellFee = newFee;
    }

    function pickWinner() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp))) % 10;
    }

    function destroy() external {
        selfdestruct(payable(owner));
    }
}
""",
        encoding="utf-8",
    )

    clean_dir = tmp_path / "clean"
    clean_dir.mkdir()
    (clean_dir / "SafeVault.sol").write_text(
        """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SafeVault {
    address public immutable owner;
    constructor() { owner = msg.sender; }
    function ping() external view returns (address) { return owner; }
}
""",
        encoding="utf-8",
    )

    report = audit_smart_contract(vuln_sol)
    assert report["risk_level"] == "CRITICAL"
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert {
        "HTP-SOL-001",
        "HTP-SOL-002",
        "HTP-SOL-003",
        "HTP-SOL-004",
        "HTP-SOL-005",
        "HTP-SOL-006",
        "HTP-SOL-007",
        "HTP-SOL-008",
        "HTP-SOL-009",
    }.issubset(rule_ids)
    # Line 4 comment must not be flagged
    assert all(f["line"] != 4 for f in report["findings"])

    clean_report = audit_smart_contract(clean_dir)
    assert clean_report["risk_level"] == "CLEAN"
    assert clean_report["finding_count"] == 0

    runner = CliRunner()
    res = runner.invoke(cli, ["audit-contract", str(vuln_sol), "--json"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["risk_level"] == "CRITICAL"


def test_scan_wallet_artifacts_always_redacts_secrets(tmp_path: Path) -> None:
    synth_ciphertext = "deadbeefcafefeed00112233445566778899aabbccddeeff"
    synth_wif = _synthetic_wif(0x42)
    synth_hex_priv = "9f" * 32
    synth_mnemonic_words = [
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "abandon",
        "about",
    ]
    synth_mnemonic = " ".join(synth_mnemonic_words)

    ks_file = tmp_path / "UTC--2026-01-01--keystore.json"
    ks_file.write_text(
        json.dumps(
            {
                "version": 3,
                "address": "1111111111111111111111111111111111111111",
                "crypto": {
                    "cipher": "aes-128-ctr",
                    "ciphertext": synth_ciphertext,
                    "kdf": "scrypt",
                },
            }
        ),
        encoding="utf-8",
    )

    env_file = tmp_path / ".env.backup"
    env_file.write_text(
        f"PRIVATE_KEY={synth_hex_priv}\n"
        f'MNEMONIC="{synth_mnemonic}"\n'
        f"BACKUP_WIF={synth_wif}\n",
        encoding="utf-8",
    )

    notes_file = tmp_path / "recovery.txt"
    notes_file.write_text(f"wallet backup phrase: {synth_mnemonic}\n", encoding="utf-8")

    report = scan_wallet_artifacts(tmp_path)
    assert report["redacted"] is True
    assert report["risk_level"] == "CRITICAL"
    rule_ids = {f["rule_id"] for f in report["findings"]}
    assert {
        "HTP-DFIR-KEYSTORE-001",
        "HTP-DFIR-WIF-001",
        "HTP-DFIR-ENV-001",
        "HTP-DFIR-BIP39-001",
    }.issubset(rule_ids)

    serialized = json.dumps(report)
    for secret_material in (synth_ciphertext, synth_wif, synth_hex_priv, synth_mnemonic, "abandon"):
        assert secret_material not in serialized

    runner = CliRunner()
    json_res = runner.invoke(cli, ["artifact-scan", str(tmp_path), "--json"])
    assert json_res.exit_code == 0, json_res.output
    table_res = runner.invoke(cli, ["artifact-scan", str(tmp_path)])
    assert table_res.exit_code == 0, table_res.output
    for secret_material in (synth_ciphertext, synth_wif, synth_hex_priv, synth_mnemonic):
        assert secret_material not in json_res.output
        assert secret_material not in table_res.output

    clean_dir = tmp_path / "clean_docs"
    clean_dir.mkdir()
    (clean_dir / "readme.txt").write_text("Nothing sensitive in this public note.\n", encoding="utf-8")
    clean_report = scan_wallet_artifacts(clean_dir)
    assert clean_report["risk_level"] == "CLEAN"
    assert clean_report["finding_count"] == 0


def test_kb_blockchain_forensics_playbooks_and_bin_htp_chain(tmp_path: Path) -> None:
    assert "blockchain-forensics" in CATEGORIES

    db_path = tmp_path / "kb.sqlite"
    init_res = init_kb(db_path)
    assert init_res["total_entries"] >= 29

    for slug in (
        "chain-onchain-tracing-clustering",
        "chain-smart-contract-drainer-forensics",
        "chain-wallet-dfir-key-exposure",
    ):
        entry = get_entry(db_path, slug)
        assert entry is not None
        assert entry["category"] == "blockchain-forensics"

    hits_trace = search_kb(db_path, "peel chain taint", category="blockchain-forensics")
    assert hits_trace and hits_trace[0]["slug"] == "chain-onchain-tracing-clustering"

    hits_drainer = search_kb(db_path, "drainer Solidity reentrancy", category="blockchain-forensics")
    assert hits_drainer and hits_drainer[0]["slug"] == "chain-smart-contract-drainer-forensics"

    hits_dfir = search_kb(db_path, "keystore WIF redacted", category="blockchain-forensics")
    assert hits_dfir and hits_dfir[0]["slug"] == "chain-wallet-dfir-key-exposure"

    root = find_repo_root()
    bin_path = root / "bin" / "htp-chain"
    assert bin_path.is_file()
    assert os.access(bin_path, os.X_OK)

    ver_proc = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, check=False)
    assert ver_proc.returncode == 0, ver_proc.stderr
    assert __version__ in ver_proc.stdout

    cls_proc = subprocess.run(
        [str(bin_path), "classify", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cls_proc.returncode == 0, cls_proc.stderr
    cls_data = json.loads(cls_proc.stdout)
    assert cls_data["valid_count"] == 1
    assert cls_data["indicators"][0]["checksum_valid"] is True
