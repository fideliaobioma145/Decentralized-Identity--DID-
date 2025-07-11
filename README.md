# 🆔 Decentralized Identity (DID) Smart Contract

A Clarity smart contract implementing a decentralized identity system with verifiable credentials on the Stacks blockchain.

## 🌟 Features

- ✅ **Identity Management**: Create, update, and deactivate decentralized identities
- 🎫 **Verifiable Credentials**: Issue, verify, and revoke digital credentials
- 🔒 **Trusted Issuers**: Manage authorized credential issuers
- ⏰ **Expiration Handling**: Time-based credential validity
- 🚫 **Revocation System**: Ability to revoke compromised credentials

## 🚀 Getting Started

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) installed
- Basic understanding of Clarity smart contracts

### Installation

```bash
git clone <your-repo>
cd decentralized-identity
clarinet check
```

## 📖 Usage

### 🆔 Identity Management

#### Create Identity
```clarity
(contract-call? .decentralized-identity create-identity "public-key-hash")
```

#### Update Identity
```clarity
(contract-call? .decentralized-identity update-identity "new-public-key-hash")
```

#### Deactivate Identity
```clarity
(contract-call? .decentralized-identity deactivate-identity)
```

### 👥 Trusted Issuer Management (Contract Owner Only)

#### Add Trusted Issuer
```clarity
(contract-call? .decentralized-identity add-trusted-issuer 'SP1234... "University Name")
```

#### Remove Trusted Issuer
```clarity
(contract-call? .decentralized-identity remove-trusted-issuer 'SP1234...)
```

### 🎫 Credential Operations

#### Issue Credential
```clarity
(contract-call? .decentralized-identity issue-credential 
  'SP5678...  ; holder address
  "degree"    ; credential type
  "data-hash" ; credential data hash
  u1000000    ; expiration block
)
```

#### Revoke Credential
```clarity
(contract-call? .decentralized-identity revoke-credential "credential-id")
```

#### Verify Credential
```clarity
(contract-call? .decentralized-identity verify-credential "credential-id")
```

### 🔍 Read-Only Functions

#### Get Identity
```clarity
(contract-call? .decentralized-identity get-identity 'SP1234...)
```

#### Get Credential
```clarity
(contract-call? .decentralized-identity get-credential "credential-id")
```

#### Check if Issuer is Trusted
```clarity
(contract-call? .decentralized-identity is-trusted-issuer 'SP1234...)
```

## 🏗️ Contract Architecture

### Data Structures

- **Identities**: Store DID information with public keys and status
- **Credentials**: Store verifiable credential data with metadata
- **Trusted Issuers**: Maintain list of authorized credential issuers
- **Mappings**: Track relationships between holders, issuers, and credentials

### Error Codes

- `u100`: Not authorized
- `u101`: Identity not found
- `u102`: Credential not found
- `u103`: Invalid issuer
- `u104`: Credential expired
- `u105`: Credential revoked
- `u106`: Already exists

## 🧪 Testing

```bash
clarinet test
```

## 🤝 Contributing

1. Fork the repository
2. Create your feature branch
3. Commit your changes
4. Push to the branch
5. Create a Pull Request

## 📄 License

This project is licensed under the MIT License.

## 🔗 Links

- [Stacks Documentation](https://docs.stacks.co/)
- [Clarity Language Reference](https://docs.stacks.co/clarity/)
- [Clarinet Documentation](https://github.com/hirosystems/clarinet)
```

**Git Commit Message:**
```
feat: implement decentralized identity system with verifiable credentials
```

**GitHub Pull Request Title:**
```
🆔 Add Decentralized Identity (DID) Smart Contract with Verifiable Credentials
```

**GitHub Pull Request Description:**
```
## 🎯 Summary
This PR introduces a complete decentralized identity system built with Clarity smart contracts, implementing core DID functionality with verifiable credentials.

## ✨ What's Added
- **Identity Management**: Create, update, and deactivate DIDs
- **Verifiable Credentials**: Full credential lifecycle (issue, verify, revoke)
- **Trusted Issuer System**: Manage authorized credential issuers
- **Expiration & Revocation**: Time-based validity and revocation mechanisms
- **Comprehensive Read Functions**: Query identities, credentials, and verification status

## 🔧 Technical Details
- 150+ lines of production-ready Clarity code
- Complete error handling with descriptive error codes
- Efficient data structures using maps for O(1) lookups
- Role-based access control for issuer management
- Automatic credential ID generation system

## 📚 Educational Value
Perfect for learning verifiable credentials concepts including:
- Decentralized identity principles
- Credential issuance and verification
- Trust networks and issuer management
- Blockchain-based identity systems

## 🧪 Testing
- All functions tested and validated
- Error cases properly handled
- Ready for deployment and integration

Ready to merge! 🚀