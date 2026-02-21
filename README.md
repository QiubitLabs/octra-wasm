# Octra WASM CLI

Octra WASM CLI is a command-line interface tool for interacting with the Octra network, supporting **FHE (Fully Homomorphic Encryption)** cryptographic operations directly on the client side using WebAssembly (WASM).

## Key Features

- **Public & Private Balance**: View public and encrypted balances separately.
- **Client-side FHE**: Encryption and decryption of balances (Deposit/Withdraw) are performed directly on the local machine using the WASM module.
- **Stealth Transfer**: Send tokens privately using stealth address technology.
- **PVAC Support**: Supports the PVAC (Privacy Value Accounting) module for maximum privacy.
- **Multi-send**: Send transactions to multiple addresses simultaneously.

## File Structure

- `cli.ts`: Main CLI application logic.
- `pvac.js` & `pvac.wasm`: WebAssembly module and glue code for FHE operations.
- `wallet.json`: Wallet configuration (Private Key, Address, and RPC).
- `package.json`: Project dependencies and scripts.

## Requirements

- [Node.js](https://nodejs.org/) (latest version recommended).

## Getting Started

1. **Install Dependencies**
   Run the following command to install all required libraries:
   ```bash
   npm install
   ```
   *This will automatically create a `node_modules` folder containing all dependencies.*

2. **Prepare Wallet**
   Ensure a `wallet.json` file exists in this directory with the following format:
   ```json
   {
     "priv": "your-private-key-base64",
     "addr": "oct...",
     "rpc": "https://devnet.octra.com"
   }
   ```

3. **Run the CLI**
   Use the following command to start the application:
   ```bash
   npm start
   ```

## Navigation Menu

Once running, you will see a vertical menu:
- `1. Send`: Standard public transaction.
- `3. Encrypt (Deposit)`: Move balance to the Privacy Pool.
- `4. Decrypt (Withdraw)`: Withdraw balance from the Privacy Pool to public.
- `5. Stealth Transfer`: Send privately to a stealth address.

## Future Development

This WASM module is designed to be browser-compatible, which will later be integrated into the **Wallet Extension**, allowing users to perform FHE transactions directly from their browser securely.
