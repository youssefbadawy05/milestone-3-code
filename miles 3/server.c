#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include "encryption.h"

#define PORT 8080
#define MAX_CLIENTS 10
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

int authenticate(char *username, char *password, char *role_out) {
    FILE *fp = fopen("users.txt", "r");
    if (!fp) return 0;

    char line[128];
    while (fgets(line, sizeof(line), fp)) {
        char file_user[64], file_pass[64], file_role[20];
        if (sscanf(line, "%s %s %s", file_user, file_pass, file_role) == 3) {
            if (strcmp(username, file_user) == 0 && strcmp(password, file_pass) == 0) {
                strcpy(role_out, file_role);
                fclose(fp);
                return 1;
            }
        }
    }
    fclose(fp);
    return 0;
}

void *handle_client(void *arg) {
    int client_socket = *(int *)arg;
    free(arg);

    char buffer[CHUNK_SIZE];
    char user_role[20];
    char username[64], password[64];

    if (secure_recv(client_socket, buffer)) {
        sscanf(buffer, "%s %s", username, password);

        if (authenticate(username, password, user_role)) {
            secure_send(client_socket, "Access Granted");

            while (1) {
                if (!secure_recv(client_socket, buffer)) break;
                
                char *command = buffer;
                int authorized = 0;

                // Milestone 3: Access Level Logic
                if (strcmp(user_role, "Top") == 0) {
                    authorized = 1;
                } else if (strcmp(user_role, "Medium") == 0) {
                    if (strstr(command, "delete") == NULL && strstr(command, "rm") == NULL) authorized = 1;
                } else if (strcmp(user_role, "Entry") == 0) {
                    if (strncmp(command, "ls", 2) == 0 || strncmp(command, "cat", 3) == 0) authorized = 1;
                }

                char output_buffer[CHUNK_SIZE] = {0};

                if (authorized) {
                    // Map generic commands to real bash commands
                    char sys_cmd[256] = {0};
                    if (strncmp(command, "delete ", 7) == 0) {
                        snprintf(sys_cmd, sizeof(sys_cmd), "rm %s", command + 7);
                    } else if (strncmp(command, "edit ", 5) == 0) {
                        snprintf(sys_cmd, sizeof(sys_cmd), "touch %s && echo 'Edited'", command + 5);
                    } else {
                        strncpy(sys_cmd, command, sizeof(sys_cmd) - 1);
                    }

                    // Execute command using popen
                    FILE *fp = popen(sys_cmd, "r");
                    if (fp == NULL) {
                        strcpy(output_buffer, "Error: Failed to execute command.");
                    } else {
                        char temp[128];
                        while (fgets(temp, sizeof(temp), fp) != NULL) {
                            if (strlen(output_buffer) + strlen(temp) < CHUNK_SIZE - 1) {
                                strcat(output_buffer, temp);
                            }
                        }
                        pclose(fp);
                        if (strlen(output_buffer) == 0) {
                            strcpy(output_buffer, "Command executed successfully (no terminal output).");
                        }
                    }
                } else {
                    snprintf(output_buffer, sizeof(output_buffer), "Access Denied: %s Level cannot run '%s'.", user_role, command);
                }

                secure_send(client_socket, output_buffer);
            }
        } else {
            secure_send(client_socket, "Access Denied");
        }
    }

    close(client_socket);
    pthread_exit(NULL);
}

int main() {
    int server_socket, client_socket;
    struct sockaddr_in server_addr, client_addr;
    socklen_t addr_size;

    server_socket = socket(AF_INET, SOCK_STREAM, 0);
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);
    server_addr.sin_addr.s_addr = INADDR_ANY;

    int opt = 1;
    setsockopt(server_socket, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    bind(server_socket, (struct sockaddr *)&server_addr, sizeof(server_addr));
    listen(server_socket, MAX_CLIENTS);

    printf("Server listening on port %d...\n", PORT);

    while (1) {
        addr_size = sizeof(client_addr);
        client_socket = accept(server_socket, (struct sockaddr *)&client_addr, &addr_size);

        int *new_sock = malloc(sizeof(int));
        *new_sock = client_socket;

        pthread_t tid;
        pthread_create(&tid, NULL, handle_client, new_sock);
        pthread_detach(tid);
    }

    close(server_socket);
    return 0;
}