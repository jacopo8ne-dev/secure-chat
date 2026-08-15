/*
 * secure_channel.h
 * Interfaccia del canale di comunicazione cifrato.
 *
 * Nasconde a client e server tutti i dettagli di crittografia e di rete:
 * loro devono solo chiamare run_chat_loop() su un socket gia' connesso.
 */

#ifndef SECURE_CHANNEL_H
#define SECURE_CHANNEL_H

/*
 * Cifra e invia un messaggio sul socket 'fd'.
 * Ritorna 0 in caso di successo, -1 in caso di errore.
 */
int send_encrypted_message(int fd, const unsigned char *msg, int msg_len);

/*
 * Riceve e decifra un messaggio dal socket 'fd', scrivendolo in 'out'.
 * Ritorna: il numero di byte del messaggio in chiaro (>0),
 *          0 se il peer ha chiuso la connessione,
 *         -1 se il messaggio e' corrotto o manomesso (tag non valido).
 */
int recv_encrypted_message(int fd, unsigned char *out, int out_max);

/*
 * Ciclo di chat bidirezionale: gestisce insieme la tastiera e il socket,
 * cifrando cio' che si invia e decifrando cio' che si riceve.
 */
void run_chat_loop(int peer_fd);

#endif /* SECURE_CHANNEL_H */
