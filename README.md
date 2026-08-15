# Secure Chat — Canale di comunicazione cifrato in C

Un'evoluzione di una normale chat TCP in cui i messaggi non viaggiano più in
chiaro sulla rete, ma **cifrati con AES-256-GCM**. Chi intercetta il traffico
vede solo byte incomprensibili; chi altera i messaggi in transito viene
**smascherato**.

Progetto in C che unisce programmazione di rete (socket TCP) e crittografia
applicata (OpenSSL), pensato per capire come si protegge davvero una
comunicazione.

---

## Cosa dimostra

- **Cifratura simmetrica** con AES-256: solo chi possiede la chiave può leggere i messaggi.
- **Cifratura autenticata (GCM)**: oltre alla segretezza, garantisce l'integrità.
  Se anche un solo byte del messaggio cifrato viene alterato, la decifratura
  fallisce e la manomissione viene rilevata.
- **Protocollo di rete corretto** su TCP, con gestione dei messaggi a lunghezza
  variabile.

---

## AES-256-GCM in breve

- **AES-256** è un cifrario simmetrico: la stessa chiave (256 bit) serve sia a
  cifrare sia a decifrare.
- **GCM** è una modalità di *cifratura autenticata* (AEAD): produce, insieme al
  testo cifrato, un **tag** di autenticazione. In fase di decifratura il tag
  viene verificato: se non corrisponde, il messaggio è stato manomesso (o la
  chiave è sbagliata) e viene rifiutato.
- Ogni messaggio usa un **IV (nonce) casuale e diverso**: riutilizzare lo stesso
  IV con la stessa chiave in GCM comprometterebbe la sicurezza, quindi ne
  generiamo uno nuovo a ogni invio.

### Formato di un messaggio sul filo

```
[ 4 byte: lunghezza N ][ IV (12 byte) | TAG (16 byte) | testo cifrato ]
```

Il prefisso di lunghezza serve perché **TCP è un flusso di byte, non di
messaggi**: una singola `recv()` potrebbe restituire un messaggio parziale o
più messaggi insieme. Sapendo quanti byte aspettarsi, il ricevente ricompone
sempre il messaggio esatto.

---

## Limite didattico importante (e onesto)

La chiave AES è **scritta nel codice sorgente**. Va bene per imparare, ma **non
è sicuro** in un sistema reale: chiunque legga il codice possiede la chiave.

Il vero problema che la sola cifratura simmetrica **non** risolve è la
**distribuzione della chiave**: come fanno due parti a mettersi d'accordo su una
chiave segreta comunicando su un canale insicuro? La risposta, nei sistemi reali,
è lo **scambio di chiavi** (es. Diffie-Hellman) e protocolli come **TLS**, che
combinano crittografia asimmetrica e simmetrica proprio per questo.

Questo progetto implementa il "motore" simmetrico; il pezzo mancante è lo scambio
sicuro della chiave.

---

## Compilazione

Richiede la libreria di sviluppo di OpenSSL. Su Ubuntu/Debian:

```bash
sudo apt install libssl-dev
make
```

Genera due eseguibili: `server` e `client`.

---

## Come provarlo

Servono due terminali sulla stessa macchina.

**Terminale 1 — avvia il server:**

```bash
./server
```

**Terminale 2 — avvia il client:**

```bash
./client 127.0.0.1
```

Scrivi in una finestra e premi Invio: il messaggio compare nell'altra, preceduto
da `Peer:`. Sulla rete, però, è transitato cifrato.

---

## Struttura

```
.
├── common.h            # Parametri di rete e crittografia (porta, chiave, lunghezze)
├── secure_channel.h    # Interfaccia del canale sicuro
├── secure_channel.c    # Crittografia AES-GCM, protocollo e loop di chat
├── server.c            # Server: accetta un client e avvia il canale
├── client.c            # Client: si connette e avvia il canale
├── Makefile
└── README.md
```

Il codice è organizzato in modo che `server.c` e `client.c` non sappiano nulla di
crittografia: tutta la complessità è isolata in `secure_channel.c`.

---

## Possibili estensioni

- **Scambio di chiavi con Diffie-Hellman**, per eliminare la chiave fissa nel codice.
- **Derivazione della chiave da una password** tramite un KDF (es. PBKDF2).
- Supporto a **più client** contemporaneamente (come nella versione non cifrata).
- Migrazione a **TLS** tramite le funzioni SSL di OpenSSL.

---

## Concetti toccati

Cifratura simmetrica (AES-256) · cifratura autenticata / AEAD (GCM) · IV/nonce ·
tag di autenticazione e integrità · uso corretto di OpenSSL (API EVP) · socket
TCP · framing con prefisso di lunghezza · separazione delle responsabilità nel
codice.
