/***************************************************************************/
/* Copyright (c) 2026 Eclipse ThreadX contributors                         */
/*                                                                         */
/* This program and the accompanying materials are made available under    */
/* the terms of the MIT License which is available at                      */
/* https://opensource.org/licenses/MIT.                                    */
/*                                                                         */
/* SPDX-License-Identifier: MIT                                            */
/***************************************************************************/

// Portions of this file were generated with AI assistance.

/* This test verifies IPv4 65,535-byte maximum datagram limits on receive
   reassembly and transmit paths.  */

#include   "tx_api.h"
#include   "nx_api.h"
#include   "nx_ip.h"
#include   "nx_udp.h"
#include   "nx_icmp.h"

extern void    test_control_return(UINT status);

#if !defined(NX_DISABLE_FRAGMENTATION) && !defined(NX_DISABLE_IPV4) && !defined(NX_DISABLE_PACKET_CHAIN)

#define     DEMO_STACK_SIZE         2048
#define     TEST_PACKET_PAYLOAD     2048
#define     TEST_PACKET_COUNT       200
#define     TEST_POOL_SIZE          ((TEST_PACKET_PAYLOAD + sizeof(NX_PACKET) + 128) * TEST_PACKET_COUNT)
#define     MAX_IPV4_DATAGRAM       65535UL
#define     MAX_IPV4_RAW_PAYLOAD    (MAX_IPV4_DATAGRAM - (ULONG)sizeof(NX_IPV4_HEADER))
#define     MAX_IPV4_UDP_PAYLOAD    (MAX_IPV4_RAW_PAYLOAD - (ULONG)sizeof(NX_UDP_HEADER))
#define     MAX_IPV4_ICMP_PAYLOAD   (MAX_IPV4_RAW_PAYLOAD - (ULONG)NX_ICMP_HEADER_SIZE)

/* Define the ThreadX and NetX object control blocks.  */

static TX_THREAD               thread_0;
static NX_PACKET_POOL          pool_0;
static NX_IP                   ip_0;
static NX_IP                   ip_1;
static NX_UDP_SOCKET           socket_0;
static NX_UDP_SOCKET           socket_1;

static UCHAR                   pool_area[TEST_POOL_SIZE];
static UCHAR                   send_buffer[MAX_IPV4_DATAGRAM + 64];
static UCHAR                   recv_buffer[MAX_IPV4_DATAGRAM + 64];

static ULONG                   error_counter;
static ULONG                   tx_packet_count;
static ULONG                   tx_bad_fragment_flags;
static ULONG                   ip1_echo_reply_count;

/* Define prototypes.  */

static void    thread_0_entry(ULONG thread_input);
#ifdef NX_NAT_ENABLE
static UINT    nat_packet_process(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT packet_process);
#endif
extern void    _nx_ram_network_driver_1500(struct NX_IP_DRIVER_STRUCT *driver_req);
extern UINT    (*advanced_packet_process_callback)(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT *operation_ptr, UINT *delay_ptr);
static UINT    packet_process_callback(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT *operation_ptr, UINT *delay_ptr);


static USHORT  compute_ip_checksum(UCHAR *ip_hdr, UINT hdr_len)
{
ULONG sum = 0;
UINT  i;

    for (i = 0; i < hdr_len; i += 2)
    {
        sum += ((ULONG)ip_hdr[i] << 8) | (ULONG)ip_hdr[i + 1];
    }

    while (sum >> 16)
    {
        sum = (sum & 0xFFFFUL) + (sum >> 16);
    }

    return((USHORT)(~sum & 0xFFFFUL));
}


static UINT  inject_ipv4_fragment(NX_IP *target_ip, ULONG src_ip, ULONG dst_ip,
                                  UCHAR protocol, USHORT id, USHORT offset_bytes,
                                  UINT more_fragments, const UCHAR *payload, ULONG payload_len)
{
NX_PACKET  *pkt;
UCHAR      *hdr;
ULONG       total_len = (ULONG)sizeof(NX_IPV4_HEADER) + payload_len;
USHORT      flags_offset;
USHORT      checksum;
UINT        status;

    status = nx_packet_allocate(&pool_0, &pkt, NX_PHYSICAL_HEADER, NX_NO_WAIT);
    if (status != NX_SUCCESS)
    {
        return(status);
    }

    /* Pre-reserve header space and copy payload cleanly.  */
    memset(pkt -> nx_packet_prepend_ptr, 0, sizeof(NX_IPV4_HEADER));
    pkt -> nx_packet_append_ptr = pkt -> nx_packet_prepend_ptr + sizeof(NX_IPV4_HEADER);
    pkt -> nx_packet_length = sizeof(NX_IPV4_HEADER);

    if (payload_len > 0)
    {
        status = nx_packet_data_append(pkt, (VOID *)payload, payload_len, &pool_0, NX_NO_WAIT);
        if (status != NX_SUCCESS)
        {
            nx_packet_release(pkt);
            return(status);
        }
    }

    hdr = pkt -> nx_packet_prepend_ptr;
    flags_offset = (USHORT)((offset_bytes / NX_IP_ALIGN_FRAGS) & NX_IP_OFFSET_MASK);
    if (more_fragments)
    {
        flags_offset |= (USHORT)NX_IP_MORE_FRAGMENT;
    }

    hdr[0] = 0x45;
    hdr[1] = 0x00;
    hdr[2] = (UCHAR)(total_len >> 8);
    hdr[3] = (UCHAR)(total_len & 0xFF);
    hdr[4] = (UCHAR)(id >> 8);
    hdr[5] = (UCHAR)(id & 0xFF);
    hdr[6] = (UCHAR)(flags_offset >> 8);
    hdr[7] = (UCHAR)(flags_offset & 0xFF);
    hdr[8] = 64;
    hdr[9] = protocol;
    hdr[10] = 0;
    hdr[11] = 0;
    hdr[12] = (UCHAR)(src_ip >> 24);
    hdr[13] = (UCHAR)(src_ip >> 16);
    hdr[14] = (UCHAR)(src_ip >> 8);
    hdr[15] = (UCHAR)(src_ip & 0xFF);
    hdr[16] = (UCHAR)(dst_ip >> 24);
    hdr[17] = (UCHAR)(dst_ip >> 16);
    hdr[18] = (UCHAR)(dst_ip >> 8);
    hdr[19] = (UCHAR)(dst_ip & 0xFF);

    checksum = compute_ip_checksum(hdr, sizeof(NX_IPV4_HEADER));
    hdr[10] = (UCHAR)(checksum >> 8);
    hdr[11] = (UCHAR)(checksum & 0xFF);

    _nx_ip_packet_deferred_receive(target_ip, pkt);
    return(NX_SUCCESS);
}


static void  inject_reassembly_sequence(NX_IP *target_ip, ULONG src_ip, ULONG dst_ip,
                                        UCHAR protocol, USHORT id, USHORT dst_port, USHORT src_port,
                                        ULONG transport_payload_len)
{
ULONG   transport_total_len = (ULONG)((protocol == NX_PROTOCOL_ICMP) ? NX_ICMP_HEADER_SIZE : sizeof(NX_UDP_HEADER)) +
                              transport_payload_len;
ULONG   offset = 0;
ULONG   chunk;
UCHAR   frag_buf[1480];
UINT    more_fragments;
ULONG   i;

    while (offset < transport_total_len)
    {
        chunk = transport_total_len - offset;
        if (chunk > 1480UL)
        {
            chunk = 1480UL;
            more_fragments = 1;
        }
        else
        {
            more_fragments = 0;
        }

        for (i = 0; i < chunk; i++)
        {
            frag_buf[i] = (UCHAR)((offset + i) & 0xFFU);
        }

        if (offset == 0)
        {
            if (protocol == NX_PROTOCOL_ICMP)
            {
            USHORT icmp_cksum;

                /* Build ICMP Echo Request header (no checksum if 0 only works with TX checksum disabled; compute valid checksum).  */
                frag_buf[0] = NX_ICMP_ECHO_REQUEST_TYPE;
                frag_buf[1] = 0;
                frag_buf[2] = 0;
                frag_buf[3] = 0;
                frag_buf[4] = (UCHAR)(id >> 8);
                frag_buf[5] = (UCHAR)(id & 0xFF);
                frag_buf[6] = 0;
                frag_buf[7] = 1;
                icmp_cksum = compute_ip_checksum(frag_buf, (UINT)chunk);
                frag_buf[2] = (UCHAR)(icmp_cksum >> 8);
                frag_buf[3] = (UCHAR)(icmp_cksum & 0xFF);
            }
            else
            {
                /* Build UDP header in the first 8 bytes of the UDP datagram (checksum 0 = disabled).  */
                frag_buf[0] = (UCHAR)(src_port >> 8);
                frag_buf[1] = (UCHAR)(src_port & 0xFF);
                frag_buf[2] = (UCHAR)(dst_port >> 8);
                frag_buf[3] = (UCHAR)(dst_port & 0xFF);
                frag_buf[4] = (UCHAR)(transport_total_len >> 8);
                frag_buf[5] = (UCHAR)(transport_total_len & 0xFF);
                frag_buf[6] = 0;
                frag_buf[7] = 0;
            }
        }

        if (inject_ipv4_fragment(target_ip, src_ip, dst_ip, protocol, id,
                                 (USHORT)offset, more_fragments, frag_buf, chunk) != NX_SUCCESS)
        {
            error_counter++;
            return;
        }

        offset += chunk;
    }
}


#ifdef CTEST
VOID test_application_define(void *first_unused_memory)
#else
void    netx_ip_fragmentation_max_length_test_application_define(void *first_unused_memory)
#endif
{
CHAR   *pointer;
UINT    status;

    pointer = (CHAR *)first_unused_memory;
    error_counter = 0;
    tx_packet_count = 0;
    tx_bad_fragment_flags = 0;
    ip1_echo_reply_count = 0;

    tx_thread_create(&thread_0, "thread 0", thread_0_entry, 0,
                     pointer, DEMO_STACK_SIZE,
                     4, 4, TX_NO_TIME_SLICE, TX_AUTO_START);
    pointer = pointer + DEMO_STACK_SIZE;

    nx_system_initialize();

    status = nx_packet_pool_create(&pool_0, "NetX Main Packet Pool", TEST_PACKET_PAYLOAD, pool_area, sizeof(pool_area));
    if (status)
    {
        error_counter++;
    }

    status = nx_ip_create(&ip_0, "NetX IP Instance 0", IP_ADDRESS(1, 2, 3, 4), 0xFFFFF000UL,
                          &pool_0, _nx_ram_network_driver_1500, pointer, 2048, 1);
    pointer = pointer + 2048;

    status += nx_ip_create(&ip_1, "NetX IP Instance 1", IP_ADDRESS(1, 2, 3, 5), 0xFFFFF000UL,
                           &pool_0, _nx_ram_network_driver_1500, pointer, 2048, 1);
    pointer = pointer + 2048;

    if (status)
    {
        error_counter++;
    }

    status = nx_arp_enable(&ip_0, (void *)pointer, 1024);
    pointer = pointer + 1024;
    status += nx_arp_enable(&ip_1, (void *)pointer, 1024);
    pointer = pointer + 1024;
    if (status)
    {
        error_counter++;
    }

    status = nx_udp_enable(&ip_0);
    status += nx_udp_enable(&ip_1);
    if (status)
    {
        error_counter++;
    }

    status = nx_icmp_enable(&ip_0);
    status += nx_icmp_enable(&ip_1);
    if (status)
    {
        error_counter++;
    }

    status = nx_ip_raw_packet_enable(&ip_0);
    status += nx_ip_raw_packet_enable(&ip_1);
    if (status)
    {
        error_counter++;
    }

    status = nx_ip_fragment_enable(&ip_0);
    status += nx_ip_fragment_enable(&ip_1);
    if (status)
    {
        error_counter++;
    }
}


static void    thread_0_entry(ULONG thread_input)
{
UINT        status;
NX_PACKET  *my_packet;
NX_PACKET  *recv_packet;
ULONG       bytes_copied;
ULONG       i;
ULONG       dropped_before;
ULONG       dropped_after;
ULONG       counter_before;
ULONG       available_before;
#ifdef NX_NAT_ENABLE
NX_PACKET  *assembly_tail;
#endif
UCHAR       near_max_payload[16];
NXD_ADDRESS addr_1;

    NX_PARAMETER_NOT_USED(thread_input);

    printf("NetX Test:   IP Fragmentation Max Length Test..........................");

    if (error_counter)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    for (i = 0; i < sizeof(send_buffer); i++)
    {
        send_buffer[i] = (UCHAR)(i & 0xFFU);
    }

    status = nx_udp_socket_create(&ip_0, &socket_0, "Socket 0", NX_IP_NORMAL, NX_FRAGMENT_OKAY, 0x80, 5);
    status += nx_udp_socket_create(&ip_1, &socket_1, "Socket 1", NX_IP_NORMAL, NX_FRAGMENT_OKAY, 0x80, 5);
    status += nx_udp_socket_bind(&socket_0, 0x88, TX_WAIT_FOREVER);
    status += nx_udp_socket_bind(&socket_1, 0x89, TX_WAIT_FOREVER);
    if (status)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    /* Warm up ARP with a small UDP exchange.  */
    status = nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, TX_WAIT_FOREVER);
    status += nx_packet_data_append(my_packet, "hi", 2, &pool_0, TX_WAIT_FOREVER);
    status += nx_udp_socket_send(&socket_0, my_packet, IP_ADDRESS(1, 2, 3, 5), 0x89);
    status += nx_udp_socket_receive(&socket_1, &recv_packet, 5 * NX_IP_PERIODIC_RATE);
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    nx_packet_release(recv_packet);

    advanced_packet_process_callback = packet_process_callback;

    /* 1. Boundary: maximum valid IPv4 UDP datagram (65,507 + 8 + 20 = 65,535 bytes) must succeed.  */
    tx_packet_count = 0;
    tx_bad_fragment_flags = 0;
    status = nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, TX_WAIT_FOREVER);
    status += nx_packet_data_append(my_packet, send_buffer, MAX_IPV4_UDP_PAYLOAD, &pool_0, TX_WAIT_FOREVER);
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    status = nx_udp_socket_send(&socket_0, my_packet, IP_ADDRESS(1, 2, 3, 5), 0x89);
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    status = nx_udp_socket_receive(&socket_1, &recv_packet, 5 * NX_IP_PERIODIC_RATE);
    if ((status != NX_SUCCESS) || (recv_packet -> nx_packet_length != MAX_IPV4_UDP_PAYLOAD))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    status = nx_packet_data_retrieve(recv_packet, recv_buffer, &bytes_copied);
    if ((status != NX_SUCCESS) || (bytes_copied != MAX_IPV4_UDP_PAYLOAD) ||
        (memcmp(recv_buffer, send_buffer, MAX_IPV4_UDP_PAYLOAD) != 0) ||
        (tx_bad_fragment_flags != 0))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    nx_packet_release(recv_packet);

    /* 2. Reject oversized IPv4 UDP datagram (65,508 + 8 + 20 = 65,536 bytes).  */
    tx_packet_count = 0;
    status = nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, TX_WAIT_FOREVER);
    status += nx_packet_data_append(my_packet, send_buffer, MAX_IPV4_UDP_PAYLOAD + 1UL, &pool_0, TX_WAIT_FOREVER);
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    status = nx_udp_socket_send(&socket_0, my_packet, IP_ADDRESS(1, 2, 3, 5), 0x89);
    if (status != NX_SIZE_ERROR)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_ERROR_CHECKING
    if (my_packet == NX_NULL)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    nx_packet_release(my_packet);
#endif
    tx_thread_sleep(10);
    if (tx_packet_count != 0)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    /* 3. Raw IPv4 send: max 65,515 bytes succeeds; 65,516 bytes is rejected.  */
    tx_packet_count = 0;
    status = nx_packet_allocate(&pool_0, &my_packet, NX_IPv4_PACKET, TX_WAIT_FOREVER);
    status += nx_packet_data_append(my_packet, send_buffer, MAX_IPV4_RAW_PAYLOAD, &pool_0, TX_WAIT_FOREVER);
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    status = nx_ip_raw_packet_send(&ip_0, my_packet, IP_ADDRESS(1, 2, 3, 5), NX_IP_NORMAL);
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    status = nx_ip_raw_packet_receive(&ip_1, &recv_packet, 5 * NX_IP_PERIODIC_RATE);
    if ((status != NX_SUCCESS) || (recv_packet -> nx_packet_length != MAX_IPV4_RAW_PAYLOAD))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    nx_packet_release(recv_packet);

    tx_packet_count = 0;
    status = nx_packet_allocate(&pool_0, &my_packet, NX_IPv4_PACKET, TX_WAIT_FOREVER);
    status += nx_packet_data_append(my_packet, send_buffer, MAX_IPV4_RAW_PAYLOAD + 1UL, &pool_0, TX_WAIT_FOREVER);
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    status = nx_ip_raw_packet_send(&ip_0, my_packet, IP_ADDRESS(1, 2, 3, 5), NX_IP_NORMAL);
    if (status != NX_SIZE_ERROR)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_ERROR_CHECKING
    if (my_packet == NX_NULL)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif

    status = nx_ip_raw_packet_source_send(&ip_0, my_packet, IP_ADDRESS(1, 2, 3, 5), 0, NX_IP_NORMAL);
    if (status != NX_SIZE_ERROR)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_ERROR_CHECKING
    if (my_packet == NX_NULL)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif

    addr_1.nxd_ip_version = NX_IP_VERSION_V4;
    addr_1.nxd_ip_address.v4 = IP_ADDRESS(1, 2, 3, 5);
    status = nxd_ip_raw_packet_send(&ip_0, my_packet, &addr_1, NX_IP_RAW >> 16, NX_IP_TIME_TO_LIVE, NX_IP_NORMAL);
    if (status != NX_SIZE_ERROR)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_ERROR_CHECKING
    if (my_packet == NX_NULL)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif

    status = nxd_ip_raw_packet_source_send(&ip_0, my_packet, &addr_1, 0, NX_IP_RAW >> 16, NX_IP_TIME_TO_LIVE, NX_IP_NORMAL);
    if (status != NX_SIZE_ERROR)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    /* Direct _nx_ip_packet_send on an oversized packet must drop and release without transmitting.  */
    counter_before = ip_0.nx_ip_invalid_transmit_packets;
    available_before = pool_0.nx_packet_pool_available;
    my_packet -> nx_packet_address.nx_packet_interface_ptr = &(ip_0.nx_ip_interface[0]);
    _nx_ip_packet_send(&ip_0, my_packet, IP_ADDRESS(1, 2, 3, 5), NX_IP_NORMAL,
                       NX_IP_TIME_TO_LIVE, NX_IP_RAW, NX_FRAGMENT_OKAY, IP_ADDRESS(1, 2, 3, 5));
    tx_thread_sleep(10);
    if ((tx_packet_count != 0) || (pool_0.nx_packet_pool_available <= available_before))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_IP_INFO
    if (ip_0.nx_ip_invalid_transmit_packets != (counter_before + 1UL))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif

    /* 4. Reject oversized ICMPv4 echo request (65,508 + 8 + 20 = 65,536 bytes).  */
    recv_packet = NX_NULL;
    status = nx_icmp_ping(&ip_0, IP_ADDRESS(1, 2, 3, 5), (CHAR *)send_buffer, MAX_IPV4_ICMP_PAYLOAD + 1UL,
                          &recv_packet, NX_IP_PERIODIC_RATE);
    if ((status != NX_SIZE_ERROR) || (recv_packet != NX_NULL) || (tx_packet_count != 0))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    /* 5. Receive side: lone fragment near max offset (65,528 + 20 + 8 = 65,556 > 65,535) must be dropped.  */
    memset(near_max_payload, 0xAA, sizeof(near_max_payload));
    dropped_before = ip_1.nx_ip_receive_packets_dropped;
    if (inject_ipv4_fragment(&ip_1, IP_ADDRESS(1, 2, 3, 4), IP_ADDRESS(1, 2, 3, 5),
                             NX_PROTOCOL_UDP, 0x1111, 65528, 0, near_max_payload, 8) != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    tx_thread_sleep(10);
    dropped_after = ip_1.nx_ip_receive_packets_dropped;
#ifndef NX_DISABLE_IP_INFO
    if (dropped_after != (dropped_before + 1UL))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif
    if (ip_1.nx_ip_fragment_assembly_head != NX_NULL)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    /* 6. Receive side: full fragment sequence extending to 65,536 bytes (20 + 65,516) must NOT reassemble/deliver.  */
    dropped_before = ip_1.nx_ip_receive_packets_dropped;
    inject_reassembly_sequence(&ip_1, IP_ADDRESS(1, 2, 3, 4), IP_ADDRESS(1, 2, 3, 5),
                               NX_PROTOCOL_UDP, 0x2222, 0x89, 0x88, MAX_IPV4_UDP_PAYLOAD + 1UL);
    tx_thread_sleep(20);
    dropped_after = ip_1.nx_ip_receive_packets_dropped;
    status = nx_udp_socket_receive(&socket_1, &recv_packet, NX_NO_WAIT);
    if (status == NX_SUCCESS)
    {
        nx_packet_release(recv_packet);
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_IP_INFO
    if (dropped_after != (dropped_before + 1UL))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif

    /* 6b. Receive side: oversized fragmented ICMP Echo Request (> 65,535 bytes) must be dropped without answering.  */
    ip1_echo_reply_count = 0;
    dropped_before = ip_1.nx_ip_receive_packets_dropped;
    inject_reassembly_sequence(&ip_1, IP_ADDRESS(1, 2, 3, 4), IP_ADDRESS(1, 2, 3, 5),
                               NX_PROTOCOL_ICMP, 0x2223, 0, 0, MAX_IPV4_ICMP_PAYLOAD + 1UL);
    tx_thread_sleep(20);
    dropped_after = ip_1.nx_ip_receive_packets_dropped;
    if (ip1_echo_reply_count != 0)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_IP_INFO
    if (dropped_after != (dropped_before + 1UL))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif

    /* 7. Receive side boundary: injected fragments totaling exactly 65,535 bytes must reassemble and deliver.  */
    inject_reassembly_sequence(&ip_1, IP_ADDRESS(1, 2, 3, 4), IP_ADDRESS(1, 2, 3, 5),
                               NX_PROTOCOL_UDP, 0x3333, 0x89, 0x88, MAX_IPV4_UDP_PAYLOAD);
    status = nx_udp_socket_receive(&socket_1, &recv_packet, 5 * NX_IP_PERIODIC_RATE);
    if ((status != NX_SUCCESS) || (recv_packet -> nx_packet_length != MAX_IPV4_UDP_PAYLOAD))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    nx_packet_release(recv_packet);

    /* 8. Forwarding: a fragment that must be refragmented is forwarded only if its end stays within 65,535 bytes.  */
    status = nx_ip_forwarding_enable(&ip_0);
    status += nx_ip_gateway_address_set(&ip_0, IP_ADDRESS(1, 2, 3, 5));
    if (status != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    /* 64,000 + 20 + 1,515 = 65,535 bytes: forwarded as two valid fragments.  */
    tx_packet_count = 0;
    tx_bad_fragment_flags = 0;
    if (inject_ipv4_fragment(&ip_0, IP_ADDRESS(1, 2, 3, 5), IP_ADDRESS(9, 9, 9, 9),
                             NX_PROTOCOL_UDP, 0x4444, 64000, 0, send_buffer, 1515) != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    tx_thread_sleep(10);
    if ((tx_packet_count != 2) || (tx_bad_fragment_flags != 0))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    /* 64,000 + 20 + 1,516 = 65,536 bytes: dropped.  */
    tx_packet_count = 0;
    counter_before = ip_0.nx_ip_fragment_failures;
    if (inject_ipv4_fragment(&ip_0, IP_ADDRESS(1, 2, 3, 5), IP_ADDRESS(9, 9, 9, 9),
                             NX_PROTOCOL_UDP, 0x4445, 64000, 0, send_buffer, 1516) != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    tx_thread_sleep(10);
    if (tx_packet_count != 0)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#ifndef NX_DISABLE_IP_INFO
    if (ip_0.nx_ip_fragment_failures != (counter_before + 1UL))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif
    nx_ip_forwarding_disable(&ip_0);

#ifdef NX_NAT_ENABLE
    /* 9. NAT: an oversized fragment claimed by NAT is dropped before reassembly.  */
    ip_1.nx_ip_nat_packet_process = nat_packet_process;
    dropped_before = ip_1.nx_ip_receive_packets_dropped;
    assembly_tail = ip_1.nx_ip_fragment_assembly_tail;
    if (inject_ipv4_fragment(&ip_1, IP_ADDRESS(1, 2, 3, 4), IP_ADDRESS(1, 2, 3, 5),
                             NX_PROTOCOL_UDP, 0x5555, 65528, 0, near_max_payload, 8) != NX_SUCCESS)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    tx_thread_sleep(10);
    ip_1.nx_ip_nat_packet_process = NX_NULL;
#ifndef NX_DISABLE_IP_INFO
    if (ip_1.nx_ip_receive_packets_dropped != (dropped_before + 1UL))
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif
    if (ip_1.nx_ip_fragment_assembly_tail != assembly_tail)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
#endif /* NX_NAT_ENABLE */

    advanced_packet_process_callback = NX_NULL;
    nx_udp_socket_unbind(&socket_0);
    nx_udp_socket_unbind(&socket_1);
    nx_udp_socket_delete(&socket_0);
    nx_udp_socket_delete(&socket_1);

    printf("SUCCESS!\n");
    test_control_return(0);
}


#ifdef NX_NAT_ENABLE
/* Claim every packet for NAT so fragments take the NAT receive path.  */
static UINT  nat_packet_process(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT packet_process)
{
    NX_PARAMETER_NOT_USED(ip_ptr);
    NX_PARAMETER_NOT_USED(packet_ptr);

    return((packet_process == NX_FALSE) ? NX_TRUE : NX_FALSE);
}
#endif


static UINT  packet_process_callback(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT *operation_ptr, UINT *delay_ptr)
{
    NX_PARAMETER_NOT_USED(operation_ptr);
    NX_PARAMETER_NOT_USED(delay_ptr);

    if (packet_ptr -> nx_packet_ip_version == NX_IP_VERSION_V4)
    {
    UCHAR *hdr = packet_ptr -> nx_packet_prepend_ptr;
    UCHAR  proto = hdr[9];

        if ((ip_ptr == &ip_1) && (proto == NX_PROTOCOL_ICMP))
        {
            ip1_echo_reply_count++;
        }

        if ((ip_ptr == &ip_0) && ((proto == NX_PROTOCOL_UDP) || (proto == NX_IP_RAW) || (proto == NX_PROTOCOL_ICMP)))
        {
        USHORT total_len = (USHORT)(((USHORT)hdr[2] << 8) | hdr[3]);
        USHORT frag_field = (USHORT)(((USHORT)hdr[6] << 8) | hdr[7]);
        ULONG  offset_bytes = (ULONG)(frag_field & NX_IP_OFFSET_MASK) * NX_IP_ALIGN_FRAGS;

            tx_packet_count++;
            if ((offset_bytes + (ULONG)total_len) > MAX_IPV4_DATAGRAM)
            {
                tx_bad_fragment_flags++;
            }
        }
    }

    return(NX_TRUE);
}

#else

#ifdef CTEST
VOID test_application_define(void *first_unused_memory)
#else
void    netx_ip_fragmentation_max_length_test_application_define(void *first_unused_memory)
#endif
{
    NX_PARAMETER_NOT_USED(first_unused_memory);

    printf("NetX Test:   IP Fragmentation Max Length Test..........................N/A\n");
    test_control_return(3);
}

#endif
