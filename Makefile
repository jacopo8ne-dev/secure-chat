# Makefile per la Secure Chat
# 'make'        compila server e client
# 'make clean'  rimuove gli eseguibili

CC      = gcc
CFLAGS  = -Wall -Wextra -std=c11
LDFLAGS = -lcrypto          # libreria crittografica OpenSSL

all: server client

server: server.c secure_channel.c secure_channel.h common.h
	$(CC) $(CFLAGS) -o server server.c secure_channel.c $(LDFLAGS)

client: client.c secure_channel.c secure_channel.h common.h
	$(CC) $(CFLAGS) -o client client.c secure_channel.c $(LDFLAGS)

clean:
	rm -f server client

.PHONY: all clean
