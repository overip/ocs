/*
   Author:  OverIP
   Source:  OCS v0.1 (cleaned up)
   License: GPL
            This program is free software; you can redistribute it and/or
            modify it under the terms of the GNU General Public License
            as published by the Free Software Foundation; either version 2
            of the License, or (at your option) any later version.
   Email:   Write me for any problem or suggestion at: OverIP@gmail.com
   Date:    01/01/2005
   Compile: gcc -Wall -Wextra -O2 ocs.c -o ocs -lpthread
   Usage:   ./ocs [-p port] [-t timeout_sec] <start_ip> <end_ip>

   NOTE: For authorized testing / personal lab equipment only.
*/

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define DEFAULT_TELNET_PORT 23
#define BUF_SIZE 700
#define DEFAULT_TIMEOUT_SEC 5

typedef struct {
    char ip_str[INET_ADDRSTRLEN];
    uint32_t ip_net;
    uint16_t port;
    int timeout_sec;
} scan_target_t;

static void print_banner(void)
{
    printf("********************************* OCS v 0.1 **********************************\n");
    printf("****                           coded by OverIP                            ****\n");
    printf("****                          under GPL License                           ****\n");
    printf("****        usage: ./ocs [-p port] [-t timeout_sec] <start_ip> <end_ip>   ****\n");
    printf("******************************************************************************\n");
}

static bool set_socket_timeouts(int sockfd, time_t seconds)
{
    struct timeval tv;
    tv.tv_sec = seconds;
    tv.tv_usec = 0;

    if (setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        return false;
    }
    if (setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        return false;
    }
    return true;
}

static void scan_host(const scan_target_t *target)
{
    struct sockaddr_in server;
    char banner[BUF_SIZE + 1];
    char user_resp[BUF_SIZE + 1];
    char enable_resp[BUF_SIZE + 1];

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        fprintf(stderr, "[!] Socket error for %s: %s\n", target->ip_str, strerror(errno));
        return;
    }

    set_socket_timeouts(sockfd, target->timeout_sec);

    memset(&server, 0, sizeof(server));
    server.sin_family = AF_INET;
    server.sin_port = htons(target->port);
    server.sin_addr.s_addr = target->ip_net;

    if (connect(sockfd, (struct sockaddr *)&server, sizeof(server)) != 0) {
        printf("\n\n(%s) Filtered or unreachable port\n", target->ip_str);
        fflush(stdout);
        close(sockfd);
        return;
    }

    printf("\n\n-%s\n", target->ip_str);
    fflush(stdout);

    memset(banner, 0, sizeof(banner));
    ssize_t n = recv(sockfd, banner, BUF_SIZE, 0);
    if (n > 0) {
        banner[n] = '\0';
    }

    printf("  | Logging in... %s\n", target->ip_str);
    fflush(stdout);

    const char *cred = "cisco\r\n";
    send(sockfd, cred, strlen(cred), 0);
    sleep(1);

    memset(user_resp, 0, sizeof(user_resp));
    n = recv(sockfd, user_resp, BUF_SIZE, 0);
    if (n > 0) {
        user_resp[n] = '\0';
    }

    bool got_enable = false;
    if (strstr(user_resp, ">") != NULL) {
        printf("  | Warning: Telnet default password found! %s\n", target->ip_str);
        fflush(stdout);

        const char *enable_cmd = "enable\r\n";
        send(sockfd, enable_cmd, strlen(enable_cmd), 0);
        sleep(1);

        send(sockfd, cred, strlen(cred), 0);
        sleep(1);

        memset(enable_resp, 0, sizeof(enable_resp));
        n = recv(sockfd, enable_resp, BUF_SIZE, 0);
        if (n > 0) {
            enable_resp[n] = '\0';
        }

        if (strstr(enable_resp, "#") != NULL) {
            got_enable = true;
            printf("  | Warning: Telnet and enable default passwords found! Router: %s\n\n\n",
                   target->ip_str);
        }
    }

    if (!got_enable) {
        printf("  | Router not vulnerable (or prompt not matched)\n");
    }

    fflush(stdout);
    close(sockfd);
}

static void *call_scan(void *arg)
{
    scan_target_t *target = (scan_target_t *)arg;
    if (target != NULL) {
        scan_host(target);
        free(target);
    }
    return NULL;
}

static void scan_range(uint32_t start_host, uint32_t end_host, uint16_t port, int timeout_sec)
{
    for (uint32_t cur = start_host; cur <= end_host; cur++) {
        scan_target_t *target = malloc(sizeof(*target));
        if (target == NULL) {
            perror("malloc");
            break;
        }

        target->ip_net = htonl(cur);
        target->port = port;
        target->timeout_sec = timeout_sec;
        struct in_addr addr = { .s_addr = target->ip_net };
        if (inet_ntop(AF_INET, &addr, target->ip_str, sizeof(target->ip_str)) == NULL) {
            snprintf(target->ip_str, sizeof(target->ip_str), "unknown");
        }

        pthread_t tid;
        if (pthread_create(&tid, NULL, call_scan, target) != 0) {
            perror("pthread_create");
            free(target);
            break;
        }
        pthread_join(tid, NULL);

        if (cur == UINT32_MAX) {
            break;
        }
    }
}

int main(int argc, char *argv[])
{
    uint16_t port = DEFAULT_TELNET_PORT;
    int timeout_sec = DEFAULT_TIMEOUT_SEC;
    int opt;

    print_banner();

    while ((opt = getopt(argc, argv, "p:t:")) != -1) {
        switch (opt) {
            case 'p': {
                char *endptr = NULL;
                long val = strtol(optarg, &endptr, 10);
                if (*optarg == '\0' || *endptr != '\0' || val <= 0 || val > 65535) {
                    fprintf(stderr, "Error: Invalid port '%s'.\n", optarg);
                    return EXIT_FAILURE;
                }
                port = (uint16_t)val;
                break;
            }
            case 't': {
                char *endptr = NULL;
                long val = strtol(optarg, &endptr, 10);
                if (*optarg == '\0' || *endptr != '\0' || val <= 0 || val > 120) {
                    fprintf(stderr, "Error: Invalid timeout '%s' (1-120s).\n", optarg);
                    return EXIT_FAILURE;
                }
                timeout_sec = (int)val;
                break;
            }
            default:
                fprintf(stderr, "Usage: %s [-p port] [-t timeout_sec] <start_ip> <end_ip>\n", argv[0]);
                return EXIT_FAILURE;
        }
    }

    if (argc - optind != 2) {
        fprintf(stderr, "Usage: %s [-p port] [-t timeout_sec] <start_ip> <end_ip>\n", argv[0]);
        return EXIT_FAILURE;
    }

    struct in_addr start_addr, end_addr;
    if (inet_pton(AF_INET, argv[optind], &start_addr) != 1 ||
        inet_pton(AF_INET, argv[optind + 1], &end_addr) != 1) {
        fprintf(stderr, "Error: Invalid IPv4 address provided.\n");
        return EXIT_FAILURE;
    }

    uint32_t start_host = ntohl(start_addr.s_addr);
    uint32_t end_host = ntohl(end_addr.s_addr);

    if (start_host > end_host) {
        fprintf(stderr, "Error: Start IP must be less than or equal to end IP.\n");
        return EXIT_FAILURE;
    }

    if (start_host == end_host) {
        printf("Single IP target.\n");
    }

    scan_range(start_host, end_host, port, timeout_sec);
    return EXIT_SUCCESS;
}
