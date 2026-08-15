/*
 * common.h
 * Parametri condivisi da client, server e canale sicuro.
 */

#ifndef COMMON_H
#define COMMON_H

#define PORT         8080    /* Porta TCP del server                              */
#define BUFFER_SIZE  1024    /* Dimensione massima di un messaggio in chiaro       */

/* Parametri di AES-256-GCM */
#define KEY_LEN      32      /* 32 byte = 256 bit: la dimensione della chiave AES  */
#define IV_LEN       12      /* Nonce/IV di 12 byte: valore unico per ogni messaggio*/
#define TAG_LEN      16      /* Tag di autenticazione GCM: il "sigillo" anti-manomissione */
#define LEN_PREFIX   4       /* 4 byte davanti a ogni messaggio con la sua lunghezza */

#endif /* COMMON_H */
