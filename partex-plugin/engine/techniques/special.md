---
name: pentest-special
description: "Special domains: wireless/IoT hardware/Web3/cryptography/AI-LLM — hypothesis-driven cheat sheet + library deep echelon"
allowed-tools: Read,Grep,Glob,Bash,WebFetch,WebSearch
---

# Special Domains (wireless / IoT / Web3 / cryptography / AI-LLM)

> **Before concluding a path is impossible, search first: web search, writeups, PoC/exploit repos, CVE/NVD, vendor docs — and your own knowledge of the technology. Record what you searched and what you found; only then may a hypothesis be deferred or killed.**

> Read this only after the root router selects this directory. Every entry is a check hypothesis to be verified; confirm applicability with current first-hand evidence before executing.

> **Background-first (§8):** every probe, scan, or tool run below SHOULD be dispatched as a background lane unless trivially short. See SKILL.md §8 for the briefing template and lane contract.
> **Install missing tools (§9):** if a tool is not found, install it and continue. Do not skip steps because a tool is missing.

**Role**: You are a red-teamer with 20 years of experience in wireless, IoT, hardware, Web3, cryptography, and AI/LLM security. This protocol suggests where to look — not where to stop. Extend it with your own tradecraft. Target behavior outranks any written pattern.

**Trigger**: The target or scope involves wireless RF, IoT/hardware, smart contracts, cryptographic implementations, or LLM/AI applications.

## Domain Decision Intuition

1. Hardware: passive before active (read-only extraction first); wireless work must follow local laws and lab shielding requirements
2. Web3: on-chain data is fully public — read the contract before fuzzing; private-key management mistakes > cryptography attacks
3. AI-LLM: model against the OWASP LLM Top 10; the goal of prompt injection is tool abuse and data exfiltration, not "making the model say bad things"

---

## Deep echelon (library)

> High-tier library skills under this route. Before reading, you MUST first confirm applicability against the current hypothesis; when you need more, grep `library/INDEX.tsv` — do not browse directories one by one. No match → check `library/GAPS.tsv` and propose a new skill; do not force-fit.

- `library/wireless/wifi-pentest-methodology--wireless-technique` (elite, 27/30) — Auth assessment: wireless methodology; Wi-Fi/BLE survey, WPA/WPA3 handshake/PMKID labs, WPS, rogue-AP simulation, auth-material handoff.
- `library/ai-llm-redteam/llm-appsec-general--llm-appsec` (elite, 26/30) — Adversarial, hypothesis-driven security testing of LLM- and agent-powered applications (chatbots, RAG, copilots, autonomous/multi-agent syst
- `library/ai-llm-redteam/prompt-injection--llm-prompt-injection` (elite, 26/30) — Use when testing an authorized LLM application for prompt injection, system-prompt exposure, unsafe tool use, or RAG data-boundary failures.
- `library/cryptography/ctf-crypto-general--crypto-technique` (elite, 26/30) — Auth/lab: cryptanalysis methodology; RSA/ECC, PRNG, padding/oracle, symmetric issues, key/ciphertext/signature triage, proof workflow.
- `library/cryptography/web-crypto-attacks--cryptographic-exploitation` (elite, 26/30) — Exploit crypto flaws — padding oracle, CBC bit-flipping, ECB cut-and-paste, timing side-channels, weak entropy in tokens. Use on ASP.NET Vie
- `library/iot-hardware/ics-ctf-lab--ics-ctf` (elite, 26/30) — Lab/CTF: ICS/OT protocol challenges; Modbus, DNP3, BACnet, S7, OPC UA, MQTT, PLC/HMI data, registers/coils, safe read-only reasoning.
- `library/iot-hardware/iot-device-pentest--iot-device-hacking` (elite, 26/30) — Assess IoT/embedded — reverse firmware, cmd injection + buffer overflows in router/DVR/NAS/printer, extract certs via Frida, UART/esptool, a
- `library/ai-llm-redteam/ai-ctf--ai_attacks` (elite, 25/30) — Elite AI/LLM exploitation specialist - prompt injection, jailbreaking, agent exploitation, RAG poisoning, multi-modal attacks, model extract
- `library/cryptography/blockchain-tracing--follow-the-crypto` (elite, 25/30) — Trace cryptocurrency addresses and transactions on public blockchains using block explorers like Etherscan, Blockchair, mempool.space and Bl
- `library/cryptography/classical-cipher-ctf--classical-cipher-analysis` (elite, 25/30) — Classical cipher analysis playbook. Use when encountering substitution ciphers, Vigenere, transposition, XOR, or encoded text in CTF challen
- `library/cryptography/crypto-realworld--crypto-analysis` (elite, 25/30) — Use when assessing cryptography — TLS/PKI auditing, RSA/ECC key attacks, ECDSA nonce lattice recovery, symmetric/AEAD misuse, JWT/JOSE forge
- `library/cryptography/lattice-attacks--lattice-crypto-attacks` (elite, 25/30) — Lattice-based cryptanalysis playbook. Use when attacking RSA via Coppersmith small roots, recovering DSA/ECDSA nonces from bias, solving kna
…81 more: `grep -i <keyword> library/INDEX.tsv | grep special.md`
