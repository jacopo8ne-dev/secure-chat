/*
 * secure_channel.c
 *
 * Il cuore del progetto: qui vivono la crittografia e la gestione del
 * protocollo di rete. Client e server usano solo le funzioni di questo modulo.
 *
 * Crittografia: AES-256-GCM tramite OpenSSL (API EVP).
 *   - AES-256      -> cifratura simmetrica con chiave da 256 bit
 *   - modalita' GCM -> cifratura AUTENTICATA: oltre a nascondere il messaggio,
 *                      produce un "tag" che rileva qualsiasi manomissione.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

#include "common.h"
#include "secure_channel.h"

/*
 * ATTENZIONE (limite didattico):
 * La chiave e' scritta qui, in chiaro, nel codice. Va benissimo per imparare,
 * ma NON e' sicuro in un sistema reale: chiunque legga il codice ha la chiave.
 * In un sistema vero la chiave non si scrive mai nel sorgente e le due parti se
 * la scambiano in modo protetto (es. Diffie-Hellman / TLS). Questo e' il vero
 * problema che la sola cifratura simmetrica non risolve.
 */
static const unsigned char AES_KEY[KEY_LEN] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10
};


/* ------------------------------------------------------------------ */
/* 1. PRIMITIVE CRITTOGRAFICHE                                         */
/* ------------------------------------------------------------------ */

/*
 * Cifra 'pt' (plaintext) con AES-256-GCM.
 * Scrive il testo cifrato in 'ct' e il tag di autenticazione in 'tag'.
 * Ritorna la lunghezza del testo cifrato, oppure -1 in caso di errore.
 */
static int aes_gcm_encrypt(const unsigned char *pt, int pt_len,
                           const unsigned char *iv,
                           unsigned char *ct, unsigned char *tag)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len, ct_len = -1;

    /* Selezioniamo l'algoritmo, impostiamo la lunghezza dell'IV, poi chiave+IV */
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, AES_KEY, iv) != 1) goto done;

    /* Cifriamo il messaggio */
    if (EVP_EncryptUpdate(ctx, ct, &len, pt, pt_len) != 1) goto done;
    ct_len = len;
    if (EVP_EncryptFinal_ex(ctx, ct + len, &len) != 1) { ct_len = -1; goto done; }
    ct_len += len;

    /* Estraiamo il tag di autenticazione (il "sigillo") */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_LEN, tag) != 1) ct_len = -1;

done:
    EVP_CIPHER_CTX_free(ctx);
    return ct_len;
}

/*
 * Decifra 'ct' con AES-256-GCM e VERIFICA il tag.
 * Ritorna la lunghezza del messaggio in chiaro, oppure -1 se il tag non e'
 * valido: significa che il messaggio e' stato manomesso o la chiave e' sbagliata.
 * Questa e' la garanzia di integrita': un byte alterato = decifratura respinta.
 */
static int aes_gcm_decrypt(const unsigned char *ct, int ct_len,
                           const unsigned char *tag,
                           const unsigned char *iv,
                           unsigned char *pt)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int len, pt_len = -1, ret;

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, IV_LEN, NULL) != 1) goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, AES_KEY, iv) != 1) goto done;

    if (EVP_DecryptUpdate(ctx, pt, &len, ct, ct_len) != 1) goto done;
    pt_len = len;

    /* Comunichiamo a OpenSSL il tag atteso, poi finalizziamo: qui avviene il controllo */
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)tag) != 1) {
        pt_len = -1; goto done;
    }
    ret = EVP_DecryptFinal_ex(ctx, pt + len, &len);
    if (ret > 0)
        pt_len += len;      /* tag valido: messaggio autentico */
    else
        pt_len = -1;        /* tag NON valido: manomissione rilevata */

done:
    EVP_CIPHER_CTX_free(ctx);
    return pt_len;
}


/* ------------------------------------------------------------------ */
/* 2. INVIO/RICEZIONE AFFIDABILE SU TCP                                */
/* ------------------------------------------------------------------ */
/*
 * TCP e' un flusso di byte, non di "messaggi": una singola recv() puo'
 * restituire meno byte del previsto, o piu' messaggi insieme. Per questo:
 *  - anteponiamo a ogni messaggio la sua lunghezza (4 byte);
 *  - leggiamo/scriviamo sempre in cicli finche' non abbiamo esattamente
 *    tutti i byte attesi.
 */

/* Invia esattamente 'len' byte, gestendo invii parziali. */
static int send_all(int fd, const unsigned char *buf, int len)
{
    int sent = 0;
    while (sent < len) {
        int n = send(fd, buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += n;
    }
    return 0;
}

/* Riceve esattamente 'len' byte. Ritorna 1 se ok, 0 se il peer chiude
   pulito prima di iniziare, -1 in caso di errore o troncamento. */
static int recv_all(int fd, unsigned char *buf, int len)
{
    int got = 0;
    while (got < len) {
        int n = recv(fd, buf + got, len - got, 0);
        if (n == 0) return (got == 0) ? 0 : -1;
        if (n < 0)  return -1;
        got += n;
    }
    return 1;
}


/* ------------------------------------------------------------------ */
/* 3. MESSAGGI CIFRATI (il protocollo applicativo)                    */
/* ------------------------------------------------------------------ */
/*
 * Formato di ogni messaggio sul filo:
 *   [ 4 byte: lunghezza N ][ IV (12) | TAG (16) | testo cifrato ]
 * dove N = 12 + 16 + lunghezza_del_testo_cifrato.
 */

int send_encrypted_message(int fd, const unsigned char *msg, int msg_len)
{
    unsigned char iv[IV_LEN];
    /* Un IV (nonce) NUOVO e casuale per ogni messaggio: fondamentale in GCM,
       riusare lo stesso IV con la stessa chiave comprometterebbe la sicurezza. */
    if (RAND_bytes(iv, IV_LEN) != 1) return -1;

    unsigned char ct[BUFFER_SIZE];
    unsigned char tag[TAG_LEN];
    int ct_len = aes_gcm_encrypt(msg, msg_len, iv, ct, tag);
    if (ct_len < 0) return -1;

    int payload_len = IV_LEN + TAG_LEN + ct_len;
    unsigned char payload[IV_LEN + TAG_LEN + BUFFER_SIZE];
    memcpy(payload,                     iv,  IV_LEN);
    memcpy(payload + IV_LEN,            tag, TAG_LEN);
    memcpy(payload + IV_LEN + TAG_LEN,  ct,  ct_len);

    /* Prefisso di lunghezza a 4 byte (big-endian) */
    unsigned char prefix[LEN_PREFIX];
    prefix[0] = (payload_len >> 24) & 0xFF;
    prefix[1] = (payload_len >> 16) & 0xFF;
    prefix[2] = (payload_len >> 8)  & 0xFF;
    prefix[3] =  payload_len        & 0xFF;

    if (send_all(fd, prefix, LEN_PREFIX) != 0) return -1;
    if (send_all(fd, payload, payload_len) != 0) return -1;
    return 0;
}

int recv_encrypted_message(int fd, unsigned char *out, int out_max)
{
    unsigned char prefix[LEN_PREFIX];
    int r = recv_all(fd, prefix, LEN_PREFIX);
    if (r == 0) return 0;      /* peer disconnesso */
    if (r < 0)  return -1;

    int payload_len = (prefix[0] << 24) | (prefix[1] << 16)
                    | (prefix[2] << 8)  |  prefix[3];

    /* Controllo di sanita': scartiamo lunghezze impossibili */
    if (payload_len < IV_LEN + TAG_LEN ||
        payload_len > IV_LEN + TAG_LEN + BUFFER_SIZE)
        return -1;

    unsigned char payload[IV_LEN + TAG_LEN + BUFFER_SIZE];
    if (recv_all(fd, payload, payload_len) != 1) return -1;

    unsigned char *iv  = payload;
    unsigned char *tag = payload + IV_LEN;
    unsigned char *ct  = payload + IV_LEN + TAG_LEN;
    int ct_len = payload_len - IV_LEN - TAG_LEN;

    if (ct_len > out_max) return -1;
    return aes_gcm_decrypt(ct, ct_len, tag, iv, out);   /* -1 se manomesso */
}


/* ------------------------------------------------------------------ */
/* 4. CICLO DI CHAT BIDIREZIONALE                                     */
/* ------------------------------------------------------------------ */

void run_chat_loop(int peer_fd)
{
    printf("Canale sicuro (AES-256-GCM) attivo. Scrivi e premi Invio.\n");

    char input[BUFFER_SIZE];
    unsigned char plain[BUFFER_SIZE];

    while (1) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(STDIN_FILENO, &fds);
        FD_SET(peer_fd, &fds);
        int max_fd = (peer_fd > STDIN_FILENO) ? peer_fd : STDIN_FILENO;

        if (select(max_fd + 1, &fds, NULL, NULL, NULL) < 0) {
            perror("select");
            break;
        }

        /* Qualcosa da tastiera: lo cifriamo e lo inviamo */
        if (FD_ISSET(STDIN_FILENO, &fds)) {
            if (fgets(input, sizeof(input), stdin) == NULL)
                break;   /* Ctrl+D: fine */
            if (send_encrypted_message(peer_fd, (unsigned char *)input,
                                       (int)strlen(input)) != 0) {
                fprintf(stderr, "Errore nell'invio.\n");
                break;
            }
        }

        /* Qualcosa dal peer: lo riceviamo e decifriamo */
        if (FD_ISSET(peer_fd, &fds)) {
            int n = recv_encrypted_message(peer_fd, plain, BUFFER_SIZE);
            if (n == 0) {
                printf("Connessione chiusa dal peer.\n");
                break;
            }
            if (n < 0) {
                fprintf(stderr, "[!] Messaggio corrotto o manomesso: scartato.\n");
                continue;
            }
            plain[n] = '\0';
            printf("Peer: %s", plain);
            fflush(stdout);
        }
    }
}
