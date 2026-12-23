#!/usr/bin/env bash
# Deploys the demo contracts to a FRESH local Anvil chain (chain 31337), so
# that they get the addresses demo.js expects. Uses Anvil's unlocked test
# accounts only. Usage: demo/setup-chain.sh [rpc-url]
set -euo pipefail
export ETH_RPC_URL="${1:-http://127.0.0.1:8545}"
cd "$(dirname "$0")/../../contracts"

DEPLOYER=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
USER=0x70997970C51812dc3A010C7d01b50e0d17dc79C8
ATTACKER=0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC
NFT=0x5FbDB2315678afecb367f032d93F642f64180aa3
TUSD=0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0
DRAINER=0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9

if [ "$(cast chain-id)" != 31337 ] || [ "$(cast nonce "$DEPLOYER")" != 0 ]; then
  echo "$ETH_RPC_URL is not a fresh local Anvil chain. Restart anvil and try again." >&2
  exit 1
fi

deploy() { # contract, then constructor arguments
  local out
  out=$(forge create --broadcast --unlocked --from "$DEPLOYER" "$@" 2>&1) || { echo "$out" >&2; exit 1; }
}
send() { # sender, then cast send arguments
  local from=$1
  shift
  cast send --unlocked --from "$from" "$@" >/dev/null
}

deploy fixtures/Tokens.sol:TestNFT
deploy fixtures/Benign.sol:ProxyLogic # unused here; keeps the addresses below stable
deploy fixtures/Tokens.sol:TestToken --constructor-args "Test USD" TUSD
deploy fixtures/Malicious.sol:Drainer --constructor-args "$ATTACKER" "[$TUSD]" "$NFT" "[1]"

send "$DEPLOYER" "$TUSD" "mint(address,uint256)" "$USER" 1000000000000000000000
send "$DEPLOYER" "$NFT" "mint(address,uint256)" "$USER" 1
# The "airdrop" got its approvals earlier; claim() then takes everything.
send "$USER" "$TUSD" "approve(address,uint256)" "$DRAINER" 1000000000000000000000
send "$USER" "$NFT" "setApprovalForAll(address,bool)" "$DRAINER" true

[ "$(cast codesize "$DRAINER")" -gt 0 ] || { echo "the demo contracts did not get the expected addresses" >&2; exit 1; }
echo "Demo contracts are ready on $ETH_RPC_URL"
