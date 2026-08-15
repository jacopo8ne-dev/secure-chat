/*
 * server.c
 *
 * Server della chat sicura. Attende un client, poi avvia il canale cifrato.
 * Tutta la crittografia e' nascosta dentro run_chat_loop().
 *
 * Uso:  ./server
 */

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "common.h"
#include "secure_channel.h"

int main(void)
{
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) { perror("socket"); exit(EXIT_FAILURE); }

    int opt = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in address;
    address.sin_family      = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port        = htons(PORT);

    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("bind"); exit(EXIT_FAILURE);
    }
    if (listen(listener, 1) < 0) {
        perror("listen"); exit(EXIT_FAILURE);
    }

    printf("Server in ascolto sulla porta %d. In attesa di un client...\n", PORT);

    struct sockaddr_in client_addr;
    socklen_t len = sizeof(client_addr);
    int client_fd = accept(listener, (struct sockaddr *)&client_addr, &len);
    if (client_fd < 0) { perror("accept"); exit(EXIT_FAILURE); }

    printf("Client connesso da %s.\n", inet_ntoa(client_addr.sin_addr));

    run_chat_loop(client_fd);

    close(client_fd);
    close(listener);
    return 0;
}
