#include <arpa/inet.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "lib.h"
#include "protocols.h"
#include "queue.h"

struct route_table_entry *rte;
struct arp_table_entry *ate;

int rte_len;
int arp_table_len;
struct route_table_entry *get_best_route(uint32_t ip);
struct arp_table_entry *get_arp_entry(uint32_t ip);

queue q;

struct packet_queue {
    int interface;
    uint32_t ip_of_next_hop;
    char buf[MAX_PACKET_LEN];
    size_t len;
};

void send_icmp_echo_reply(char *buf, size_t len, int interface) {
    struct ip_hdr *ip = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
    struct ether_hdr *eth = (struct ether_hdr *)buf;
    struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

    uint8_t old_dhost[6];
    uint8_t old_shost[6];
    memcpy(old_dhost, eth->ethr_dhost, 6);
    memcpy(old_shost, eth->ethr_shost, 6);
    memcpy(eth->ethr_dhost, old_shost, 6);
    get_interface_mac(interface, eth->ethr_shost);

    uint32_t old_src = ip->source_addr;
    
    ip->ttl = 64;
    ip->source_addr = inet_addr(get_interface_ip(interface));
    ip->dest_addr = old_src;
    ip->checksum = 0;
    icmp->check = 0;
    icmp->mcode = 0;
    icmp->mtype = 0;
    

    int ip_hdr_len = ip->ihl * 4;
    int icmp_len = ntohs(ip->tot_len) - ip_hdr_len;

    icmp->check = htons(checksum((uint16_t *)icmp, icmp_len));
    ip->checksum = htons(checksum((uint16_t *)ip, ip_hdr_len));

    send_to_link(len, buf, interface);
}

void send_icmp_error(char *old_buf, int recv_interface, uint8_t type, uint8_t code) {
    char buf[MAX_PACKET_LEN];
    memset(buf, 0, MAX_PACKET_LEN);
    struct ip_hdr *ip = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
    struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
    struct ether_hdr *old_eth = (struct ether_hdr *)old_buf;
    struct ip_hdr *old_ip = (struct ip_hdr *)(old_buf + sizeof(struct ether_hdr));
    struct ether_hdr *eth = (struct ether_hdr *)buf;

    int old_ip_hdr_len = old_ip->ihl * 4;
    int copied_data = 8;

    memcpy(eth->ethr_dhost, old_eth->ethr_shost, 6);
    get_interface_mac(recv_interface, eth->ethr_shost);
    eth->ethr_type = htons(0x0800);

    
    ip->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + old_ip_hdr_len + copied_data);
    ip->tos = 0;
    ip->ver = 4;
    ip->ihl = 5;
    ip->id = htons(4);
    ip->frag = htons(0);
    ip->ttl = 64;
    ip->proto = 1;
    ip->source_addr = inet_addr(get_interface_ip(recv_interface));
    ip->dest_addr = old_ip->source_addr;
    ip->checksum = 0;

    icmp->mcode = code;
    icmp->mtype = type;
    icmp->check = 0;
    icmp->un_t.gateway_addr = 0;

    char *icmp_payload = buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr);
    memcpy(icmp_payload, old_ip, old_ip_hdr_len + copied_data);

    int icmp_len = sizeof(struct icmp_hdr) + old_ip_hdr_len + copied_data;
    icmp->check = htons(checksum((uint16_t *)icmp, icmp_len));

    ip->checksum = htons(checksum((uint16_t *)ip, sizeof(struct ip_hdr)));

    send_to_link(sizeof(struct ether_hdr) + ntohs(ip->tot_len), buf, recv_interface);
}

struct TrieNode {
    int child[2];
    int idx;
};

struct TrieNode trie[200000];
int count = 1;

struct route_table_entry *get_best_route(uint32_t ip) {
    int j = 0;
    uint32_t ip_dest = ntohl(ip);
    struct route_table_entry *best = NULL;
    for (int i = 31; i >= -1; i--) {
        if (trie[j].idx != -1) {
            best = &rte[trie[j].idx];
        }
        if (i == -1) {
            break;
        }
        int bit = (ip_dest >> i) & 1;
        if (trie[j].child[bit] == -1) {
            break;
        }
        j = trie[j].child[bit];
    }
    return best;
}

int lungime_mask(uint32_t mask) {
    int len = 0;

    for (int i = 31; i >= 0; i--) {
        if (((mask >> i) & 1) != 0) {
            len++;
        } else {
            break;
        }
    }
    return len;
}
void insert(uint32_t pref, uint32_t msk, int index) {
    int j = 0;
    uint32_t prefix = ntohl(pref);
    uint32_t mask = ntohl(msk);

    int lungime = lungime_mask(mask);
    for (int i = 31; i > 31 - lungime; i--) {
        int bit = (prefix >> i) & 1;
        if (trie[j].child[bit] == -1) {
            trie[count].child[0] = -1;
            trie[count].child[1] = -1;
            trie[count].idx = -1;
            trie[j].child[bit] = count++;
        }
        j = trie[j].child[bit];
    }
    trie[j].idx = index;
}

void create_packet(struct packet_queue *p, struct route_table_entry *best, uint32_t next, char *buf, size_t len) {
    memcpy(p->buf, buf, len);
    p->len = len;
    p->interface = best->interface;
    p->ip_of_next_hop = next;
}

struct arp_table_entry *get_arp_entry(uint32_t ip) {
    for (int i = 0; i < arp_table_len; i++) {
        if (ate[i].ip == ip) {
            return &ate[i];
        }
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    char buf[MAX_PACKET_LEN];

    // Do not modify this line
    init(argv + 2, argc - 2);

    q = create_queue();
    rte = malloc(sizeof(struct route_table_entry) * 100000);
    ate = malloc(sizeof(struct arp_table_entry) * 100);

    rte_len = read_rtable(argv[1], rte);
    for (int i = 0; i < 200000; i++) {
        trie[i].child[0] = -1;
        trie[i].child[1] = -1;
        trie[i].idx = -1;
    }
    count = 1;
    for (int i = 0; i < rte_len; i++) {
        insert(rte[i].prefix, rte[i].mask, i);
    }
    arp_table_len = 0;

    while (1) {
        size_t interface;
        size_t len;

        uint8_t my_mac[6];
        uint32_t my_ip;

        interface = recv_from_any_link(buf, &len);
        DIE(interface < 0, "recv_from_any_links");
        struct ether_hdr *eh = (struct ether_hdr *)buf;
        get_interface_mac(interface, &my_mac[0]);
        my_ip = inet_addr(get_interface_ip(interface));
        uint8_t broadcast[6] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

        if (len < sizeof(struct ether_hdr)) {
            continue;
        }

        if (memcmp(eh->ethr_dhost, my_mac, 6) == 0 || memcmp(eh->ethr_dhost, broadcast, 6) == 0)  // pot prelua pachetul ?
        {
            // ARP PACKET
            if (ntohs(eh->ethr_type) == 0x0806) {
                if (len < sizeof(struct ether_hdr) + sizeof(struct arp_hdr)) {
                    continue;
                }
                struct arp_hdr *arp = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
                if (ntohs(arp->opcode) == 1 && arp->tprotoa == my_ip) {
                    struct arp_table_entry *existing = get_arp_entry(arp->sprotoa);
                    if (existing == NULL) {
                        memcpy(ate[arp_table_len].mac, arp->shwa, 6);
                        ate[arp_table_len].ip = arp->sprotoa;
                        arp_table_len++;
                    } else {
                        memcpy(existing->mac, arp->shwa, 6);
                    }
                    uint32_t ip_sender = arp->sprotoa;
                    uint8_t mac_sender[6];
                    memcpy(mac_sender, arp->shwa, 6);

                    struct arp_hdr *arp_new = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
                    struct ether_hdr *eth = (struct ether_hdr *)buf;
                    uint8_t my_mac[6];
                    get_interface_mac(interface, my_mac);

                    memcpy(eth->ethr_dhost, mac_sender, 6);
                    memcpy(eth->ethr_shost, my_mac, 6);
                    eth->ethr_type = htons(0x0806);

                    arp_new->hw_len = 6;
                    arp_new->hw_type = htons(1);
                    arp_new->proto_len = 4;
                    arp_new->opcode = htons(2);
                    arp_new->proto_type = htons(0x0800);

                    memcpy(arp_new->shwa, my_mac, 6);
                    arp_new->sprotoa = my_ip;

                    memcpy(arp_new->thwa, mac_sender, 6);
                    arp_new->tprotoa = ip_sender;
                    send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buf, interface);
                }

                if (ntohs(arp->opcode) == 2) {
                    memcpy(ate[arp_table_len].mac, arp->shwa, 6);
                    ate[arp_table_len].ip = arp->sprotoa;
                    arp_table_len++;

                    uint32_t the_ip = arp->sprotoa;
                    queue new_q = create_queue();
                    while (queue_empty(q) != true) {
                        struct packet_queue *taken = queue_deq(q);
                        if (taken->ip_of_next_hop != the_ip)  // nu e bun
                        {
                            // il iau sa l pun la final
                            queue_enq(new_q, taken);
                        } else {  // e bun
                            // il iau sa l trimit
                            struct ether_hdr *eth = (struct ether_hdr *)taken->buf;
                            memcpy(eth->ethr_dhost, arp->shwa, 6);
                            get_interface_mac(taken->interface, eth->ethr_shost);

                            send_to_link(taken->len, taken->buf, taken->interface);
                            free(taken);
                        }
                    }
                    q = new_q;
                }
                continue;
            }

            // IP PACKET
            struct ip_hdr *iph;
            iph = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));

            my_ip = inet_addr(get_interface_ip(interface));  // am i final destination ?
            if (my_ip == iph->dest_addr) {
                // I AM FINAL DESTINATION->CHECK & PROCESS

                if (checksum((uint16_t *)iph, sizeof(struct ip_hdr)) == 0) {
                    if (iph->proto == 1) {
                        struct icmp_hdr *icmp = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
                        if (icmp->mtype == 8 && icmp->mcode == 0) {
                            send_icmp_echo_reply(buf, len, interface);
                        }
                    }
                    continue;
                }
                // CHECK
                if (ntohs(eh->ethr_type) == 0x0800) {
                    if (len < sizeof(struct ether_hdr) + sizeof(struct ip_hdr)) {
                        continue;
                    }

                    if (checksum((uint16_t *)iph, sizeof(struct ip_hdr)) != 0) {
                        // DROP PACKET - checksum not correct
                        continue;
                    }
                }

            } else {
                // FORWARD
                //  NOT FINAL DESTINATION ->CHECK, MODIFY & FORWARD

                // IP PACKET
                // CHECK
                if (ntohs(eh->ethr_type) == 0x0800) {
                    if (checksum((uint16_t *)iph, sizeof(struct ip_hdr)) != 0) {
                        // DROP PACKET - checksum not correct
                        continue;
                    }

                    if (iph->ttl == 0 || iph->ttl == 1) {
                        // DROP PACKET -TIME LIMIT EXCEEDED ERROR
                        send_icmp_error(buf, interface, 11, 0);
                        continue;
                    }

                    struct route_table_entry *best;
                    best = get_best_route(iph->dest_addr);
                    if (best == NULL) {
                        // nu a fost gasit in tabel
                        // DESTINATION NOT FOUND ERROR
                        send_icmp_error(buf, interface, 3, 0);
                        continue;
                    }

                    // MODIFY
                    iph->ttl--;
                    iph->checksum = 0;
                    iph->checksum = htons(checksum((uint16_t *)iph, sizeof(struct ip_hdr)));
                    get_interface_mac(best->interface, eh->ethr_shost);

                    struct arp_table_entry *arp;

                    uint32_t next = best->next_hop;
                    if (next == 0) {
                        next = iph->dest_addr;
                    }

                    arp = get_arp_entry(next);

                    if (arp == NULL) {
                        bool waiting = false;
                        queue q_temp = create_queue();

                        while (!queue_empty(q)) {
                            struct packet_queue *pkt = queue_deq(q);
                            if (pkt->ip_of_next_hop == next) {
                                waiting = true;
                            }
                            queue_enq(q_temp, pkt);
                        }
                        q = q_temp;

                        struct packet_queue *p = malloc(sizeof(struct packet_queue));
                        create_packet(p, best, next, buf, len);  // creez pachetul
                        queue_enq(q, p);                         // il bag in coada
                        // ARP REQUEST
                        if (waiting == false) {
                            char buffer[MAX_PACKET_LEN];
                            memset(buffer, 0, MAX_PACKET_LEN);

                            struct ether_hdr *eth_arp = (struct ether_hdr *)buffer;
                            memcpy(eth_arp->ethr_dhost, broadcast, 6);
                            get_interface_mac(best->interface, eth_arp->ethr_shost);
                            eth_arp->ethr_type = htons(0x0806);

                            struct arp_hdr *arp_arp = (struct arp_hdr *)(buffer + sizeof(struct ether_hdr));
                            arp_arp->hw_len = 6;
                            arp_arp->proto_len = 4;
                            arp_arp->hw_type = htons(1);
                            arp_arp->proto_type = htons(0x0800);
                            arp_arp->opcode = htons(1);

                            get_interface_mac(best->interface, arp_arp->shwa);
                            arp_arp->sprotoa = inet_addr(get_interface_ip(best->interface));

                            memset(arp_arp->thwa, 0, 6);
                            arp_arp->tprotoa = next;
                            send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), buffer, best->interface);
                        }
                        continue;
                    }
                    memcpy(eh->ethr_dhost, arp->mac, 6);
                    send_to_link(len, buf, best->interface);
                }
            }
        }

        // TODO: Implement the router forwarding logic

        /* Note that packets received are in network order,
                    any header field which has more than 1 byte will need to be conerted to
                    host order. For example, ntohs(eth_hdr->ether_type). The oposite is needed when
                    sending a packet on the link, */
    }
}