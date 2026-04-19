#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include "encryption.h"

#define PORT 8080
#define CHUNK_SIZE 1024

const unsigned char key[32] = "01234567890123456789012345678901"; 

// Helper function to encrypt and send large buffers
void secure_send(int sock, const char *msg) {
    unsigned char buffer[CHUNK_SIZE];
    unsigned char encrypted[CHUNK_SIZE];
    memset(buffer, 0, CHUNK_SIZE);
    strncpy((char*)buffer, msg, CHUNK_SIZE - 1);

    for (int i = 0; i < CHUNK_SIZE; i += AES_BLOCK_SIZE) {
        aes_encrypt(buffer + i, encrypted + i, key);
    }
    send(sock, encrypted, CHUNK_SIZE, 0);
}

// Helper function to receive and decrypt large buffers
int secure_recv(int sock, char *msg) {
    unsigned char encrypted[CHUNK_SIZE];
    unsigned char decrypted[CHUNK_SIZE];
    memset(msg, 0, CHUNK_SIZE);

    int bytes = recv(sock, encrypted, CHUNK_SIZE, 0);
    if (bytes <= 0) return 0;

    for (int i = 0; i < CHUNK_SIZE; i += AES_BLOCK_SIZE) {
        aes_decrypt(encrypted + i, decrypted + i, key);
    }
    strncpy(msg, (char*)decrypted, CHUNK_SIZE - 1);
    return bytes;
}

int main() {
    int sock;
    struct sockaddr_in server_addr;
    char buffer[CHUNK_SIZE];

    sock = socket(AF_INET, SOCK_STREAM, 0);
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);
    server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        printf("Connection Failed\n");
        return 1;
    }

    char username[64], password[64];
    printf("Enter username: ");
    scanf("%s", username);
    printf("Enter password: ");
    scanf("%s", password);

    char creds[128];
    snprintf(creds, sizeof(creds), "%s %s", username, password);
    
    secure_send(sock, creds);
    secure_recv(sock, buffer);
    printf("[SERVER] %s\n", buffer);

    if (strcmp(buffer, "Access Granted") == 0) {
        // Clear stdin buffer
        int c;
        while ((c = getchar()) != '\n' && c != EOF);

        while (1) {
            printf("\nCommand (e.g., 'ls', 'cat file.txt', 'delete file.txt', 'exit'): ");
            fgets(buffer, CHUNK_SIZE, stdin);
            buffer[strcspn(buffer, "\n")] = 0; // Remove newline

            if (strcmp(buffer, "exit") == 0) break;
            if (strlen(buffer) == 0) continue;

            secure_send(sock, buffer);
            secure_recv(sock, buffer);
            
            printf("--- SERVER OUTPUT ---\n%s\n---------------------\n", buffer);
        }
    }

    close(sock);
    return 0;
}