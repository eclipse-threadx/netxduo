/***************************************************************************/
/* Copyright (c) 2024 Microsoft Corporation                                */
/* Copyright (c) 2026 Eclipse ThreadX contributors                         */
/*                                                                         */
/* This program and the accompanying materials are made available under    */
/* the terms of the MIT License which is available at                      */
/* https://opensource.org/licenses/MIT.                                    */
/*                                                                         */
/* SPDX-License-Identifier: MIT                                            */
/***************************************************************************/

/* Portions of this file were generated with AI assistance. */

/* This NetX test concentrates on the raw packet IPv6 send/receive operation.  */

#include   "tx_api.h"
#include   "nx_api.h"
extern void    test_control_return(UINT status);
#if defined(__PRODUCT_NETXDUO__) && defined(FEATURE_NX_IPV6)
#include   "nx_tcp.h"
#include   "nx_udp.h"
#include   "nx_ip.h"
#include   "nx_ipv6.h"

#define     DEMO_STACK_SIZE         2048
#define     RAW_MULTICAST_GROUP_ID  0x00001048UL


/* Define the ThreadX and NetX object control blocks...  */

static TX_THREAD               ntest_0;
static TX_THREAD               ntest_1;

static NX_PACKET_POOL          pool_0;
static NX_IP                   ip_0;
static NX_IP                   ip_1;


/* Define the counters used in the test application...  */

static ULONG                   error_counter;
static ULONG                   raw_hop_limits[3];
static ULONG                   raw_traffic_classes[3];
static ULONG                   raw_source[4];
static ULONG                   raw_source_seen;
static ULONG                   raw_source_mismatch;
static ULONG                   raw_multicast_source;
static UINT                    raw_multicast_interface;
static UINT                    raw_multicast_seen;

/* Define thread prototypes.  */

static void    ntest_0_entry(ULONG thread_input);
static void    ntest_1_entry(ULONG thread_input);
static UINT    raw_packet_process(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT *operation_ptr, UINT *delay_ptr);
static VOID    raw_multicast_driver(NX_IP_DRIVER *driver_req);
#if (NX_MAX_PHYSICAL_INTERFACES > 1) && (NX_MAX_IPV6_ADDRESSES >= 3)
static VOID    raw_multicast_test(UINT secondary_index);
#endif
extern void    _nx_ram_network_driver_1500(struct NX_IP_DRIVER_STRUCT *driver_req);
extern UINT    (*advanced_packet_process_callback)(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT *operation_ptr, UINT *delay_ptr);


static NXD_ADDRESS  ipv6_addr_0;
static NXD_ADDRESS  ipv6_addr_1;
static NXD_ADDRESS  ipv6_addr_wrong;

/* Define what the initial system looks like.  */

#ifdef CTEST
VOID test_application_define(void *first_unused_memory)
#else
void    netx_ipv6_raw_packet_test_application_define(void *first_unused_memory)
#endif
{

CHAR    *pointer;
UINT    status;

    
    /* Setup the working pointer.  */
    pointer = (CHAR *) first_unused_memory;

    error_counter = 0;
    raw_source_seen = 0;
    raw_source_mismatch = 0;

    /* Create the main thread.  */
    tx_thread_create(&ntest_0, "thread 0", ntest_0_entry, 0,  
            pointer, DEMO_STACK_SIZE, 
            3, 3, TX_NO_TIME_SLICE, TX_AUTO_START);
    pointer = pointer + DEMO_STACK_SIZE;

    tx_thread_create(&ntest_1, "thread 1", ntest_1_entry, 0,  
            pointer, DEMO_STACK_SIZE, 
            4, 4, TX_NO_TIME_SLICE, TX_AUTO_START);
    pointer = pointer + DEMO_STACK_SIZE;

    /* Initialize the NetX system.  */
    nx_system_initialize();

    /* Create a packet pool.  */
    status = nx_packet_pool_create(&pool_0, "NetX Main Packet Pool", 256, pointer, 8192);
    pointer = pointer + 8192;
    if (status != NX_SUCCESS)
        error_counter++;

    /* Create IP instances.  */
    status = nx_ip_create(&ip_0, "NetX IP Instance 0", IP_ADDRESS(1, 2, 3, 9), 0xFFFFFF00UL, &pool_0, _nx_ram_network_driver_1500,
                    pointer, 2048, 1);
    pointer = pointer + 2048;
    if (status != NX_SUCCESS)
        error_counter++;

    status = nx_ip_create(&ip_1, "NetX IP Instance 1", IP_ADDRESS(1, 2, 3, 10), 0xFFFFFF00UL, &pool_0, raw_multicast_driver,
                    pointer, 2048, 1);
    pointer = pointer + 2048;
    if (status != NX_SUCCESS)
        error_counter++;

#if (NX_MAX_PHYSICAL_INTERFACES > 1) && (NX_MAX_IPV6_ADDRESSES >= 3)
    status = nx_ip_interface_attach(&ip_1, "Secondary interface", IP_ADDRESS(2, 3, 4, 10),
                                    0xFFFFFF00UL, raw_multicast_driver);
    if (status != NX_SUCCESS)
        error_counter++;
#endif

#ifndef NX_DISABLE_IPV4
    /* Enable ARP and supply ARP cache memory for IP Instance 0.  */
    status = nx_arp_enable(&ip_0, (void *) pointer, 1024);
    pointer = pointer + 1024;
    if (status != NX_SUCCESS)
        error_counter++;

    status =  nx_arp_enable(&ip_1, (void *) pointer, 1024);
    pointer = pointer + 1024;
    if (status != NX_SUCCESS)
        error_counter++;
#endif

    /* Enable UDP for IP instances. */
    status = nx_udp_enable(&ip_0);
    if (status != NX_SUCCESS)
        error_counter++;

    status = nx_udp_enable(&ip_1);
    if (status != NX_SUCCESS)
        error_counter++;
    
    ipv6_addr_0.nxd_ip_version = NX_IP_VERSION_V6;
    ipv6_addr_0.nxd_ip_address.v6[0] = 0x20010000;
    ipv6_addr_0.nxd_ip_address.v6[1] = 0x00000000;
    ipv6_addr_0.nxd_ip_address.v6[2] = 0x00000000;
    ipv6_addr_0.nxd_ip_address.v6[3] = 0x00010001;

    ipv6_addr_1.nxd_ip_version = NX_IP_VERSION_V6;
    ipv6_addr_1.nxd_ip_address.v6[0] = 0x20010000;
    ipv6_addr_1.nxd_ip_address.v6[1] = 0x00000000;
    ipv6_addr_1.nxd_ip_address.v6[2] = 0x00000000;
    ipv6_addr_1.nxd_ip_address.v6[3] = 0x00010002;

    /* Put a non-matching address in slot 0. The raw send to 2001::/64
       must use ipv6_addr_1 in the next slot. */
    ipv6_addr_wrong = ipv6_addr_1;
    ipv6_addr_wrong.nxd_ip_address.v6[0] = 0x30010000;

    /* Enable IPv6 */
    status = nxd_ipv6_enable(&ip_0);
    if (status != NX_SUCCESS)
        error_counter++;

    status = nxd_ipv6_enable(&ip_1);
    if (status != NX_SUCCESS)
        error_counter++;

    status = nxd_icmp_enable(&ip_0);
    if(status != NX_SUCCESS)
        error_counter++;

    status = nxd_icmp_enable(&ip_1);
    if(status)
        error_counter++;

    status =  nx_ip_raw_packet_enable(&ip_0);
    if (status != NX_SUCCESS)
        error_counter++;

    status = nx_ip_raw_packet_enable(&ip_1);
    if (status != NX_SUCCESS)
        error_counter++;
}



/* Define the test threads.  */

static void    ntest_0_entry(ULONG thread_input)
{

UINT        status;
NX_PACKET   *my_packet;
ULONG       value;

    
    /* Print out test information banner.  */
    printf("NetX Test:   IPv6 Raw Packet Test......................................");

    /* Check for earlier error.  */
    if (error_counter)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }

    status = nxd_ipv6_address_set(&ip_0, 0, &ipv6_addr_0, 64, NX_NULL);
    if(status != NX_SUCCESS)
        error_counter++;

    /* DAD */
    tx_thread_sleep(5 * NX_IP_PERIODIC_RATE);

    /* Check the status of the IP instances.  */
    status =  nx_ip_status_check(&ip_0, NX_IP_INITIALIZE_DONE, &value, NX_IP_PERIODIC_RATE);

    /* Check for an error.  */
    if ((status) || (value != NX_IP_INITIALIZE_DONE))
        error_counter++;

    /* Now, pickup the three raw packets that should be queued on the other IP instance.  */
    status =  nx_ip_raw_packet_receive(&ip_0, &my_packet, 2 * NX_IP_PERIODIC_RATE);
    if (status != NX_SUCCESS)
        error_counter++;

   if(memcmp(my_packet -> nx_packet_prepend_ptr, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28))
        error_counter++;

    status = nx_packet_release(my_packet); 
    if (status != NX_SUCCESS)
        error_counter++;

#ifndef NX_DISABLE_IPV4
    /* Receive the second packet.  */
    status =  nx_ip_raw_packet_receive(&ip_0, &my_packet, NX_IP_PERIODIC_RATE);
    if (status != NX_SUCCESS)
        error_counter++;

    if(memcmp(my_packet -> nx_packet_prepend_ptr, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28))
        error_counter++;
   
    status = nx_packet_release(my_packet); 
    if (status != NX_SUCCESS)
        error_counter++;
#endif

    /* Receive the third packet.  */
    status =  nx_ip_raw_packet_receive(&ip_0, &my_packet, NX_IP_PERIODIC_RATE);
    if (status != NX_SUCCESS)
        error_counter++;
   
    if(memcmp(my_packet -> nx_packet_prepend_ptr, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28))
        error_counter++;

    status = nx_packet_release(my_packet); 
    if (status != NX_SUCCESS)
        error_counter++;

    /* Receive the last packet.  */
    status =  nx_ip_raw_packet_receive(&ip_0, &my_packet, NX_IP_PERIODIC_RATE);
    if (status != NX_SUCCESS)
        error_counter++;
   
    if(memcmp(my_packet -> nx_packet_prepend_ptr, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28))
        error_counter++;

    status = nx_packet_release(my_packet); 
    if (status != NX_SUCCESS)
        error_counter++;
   
    /* Attempt to receive a packet on an empty queue.... should be an error.  */
    status =  nx_ip_raw_packet_receive(&ip_0, &my_packet, NX_IP_PERIODIC_RATE);

    if (status != NX_NO_PACKET)
        error_counter++;

    /* Suspend thread_0 to let thread_1 disable the raw, which will call raw_packet_cleanup */
    nx_ip_raw_packet_receive(&ip_0, &my_packet, 5 * NX_IP_PERIODIC_RATE);

    if(error_counter)
    {
        printf("ERROR!\n");
        test_control_return(1);
    }
    else
    {
        printf("SUCCESS!\n");
        test_control_return(0);
    }
}

static void  ntest_1_entry(ULONG thread_input)
{
UINT        status;
NX_PACKET   *my_packet;
ULONG       value;
NXD_ADDRESS dest_addr;
NX_PACKET   *sent_packet;
NX_IPV6_HEADER *ipv6_header;
ULONG       source[4];
#if (NX_MAX_PHYSICAL_INTERFACES > 1) && (NX_MAX_IPV6_ADDRESSES >= 3)
NXD_ADDRESS secondary_address;
UINT        secondary_index = NX_MAX_IPV6_ADDRESSES;
#endif


    status = nxd_ipv6_address_set(&ip_1, 0, &ipv6_addr_wrong, 64, NX_NULL);
    if(status != NX_SUCCESS)
        error_counter++;

    status = nxd_ipv6_address_set(&ip_1, 0, &ipv6_addr_1, 64, NX_NULL);
    if(status != NX_SUCCESS)
        error_counter++;

#if (NX_MAX_PHYSICAL_INTERFACES > 1) && (NX_MAX_IPV6_ADDRESSES >= 3)
    secondary_address = ipv6_addr_1;
    secondary_address.nxd_ip_address.v6[0] = 0x50010000UL;
    status = nxd_ipv6_address_set(&ip_1, 1, &secondary_address, 64, &secondary_index);
    if (status != NX_SUCCESS)
        error_counter++;
#endif

    /* DAD */
    tx_thread_sleep(5 * NX_IP_PERIODIC_RATE);

    /* Check the status of the IP instances.  */
    status =  nx_ip_status_check(&ip_1, NX_IP_INITIALIZE_DONE, &value, NX_IP_PERIODIC_RATE);

    /* Check for an error.  */
    if ((status) || (value != NX_IP_INITIALIZE_DONE))
        error_counter++;

#ifndef NX_DISABLE_LOOPBACK_INTERFACE
    /* The loopback send must use ::1 as its source, even with a global
       address occupying slot 0.  */
    dest_addr.nxd_ip_version = NX_IP_VERSION_V6;
    dest_addr.nxd_ip_address.v6[0] = 0;
    dest_addr.nxd_ip_address.v6[1] = 0;
    dest_addr.nxd_ip_address.v6[2] = 0;
    dest_addr.nxd_ip_address.v6[3] = 1;
    status = nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, NX_WAIT_FOREVER);
    if (status == NX_SUCCESS)
    {
        status = nx_packet_data_append(my_packet, "loopback", 8, &pool_0, NX_WAIT_FOREVER);
        if (status == NX_SUCCESS)
        {
            status = nxd_ip_raw_packet_send(&ip_1, my_packet, &dest_addr,
                                            NX_IP_RAW >> 16, 0x80, NX_IP_NORMAL);
        }
        if (status == NX_SUCCESS)
        {
            status = nx_ip_raw_packet_receive(&ip_1, &my_packet, NX_IP_PERIODIC_RATE);
            if (status == NX_SUCCESS)
            {
                /* IPv6 receive processing has already converted these words. */
                ipv6_header = (NX_IPV6_HEADER *)my_packet -> nx_packet_ip_header;
                source[0] = ipv6_header -> nx_ip_header_source_ip[0];
                source[1] = ipv6_header -> nx_ip_header_source_ip[1];
                source[2] = ipv6_header -> nx_ip_header_source_ip[2];
                source[3] = ipv6_header -> nx_ip_header_source_ip[3];
                if ((source[0] != 0) || (source[1] != 0) ||
                    (source[2] != 0) || (source[3] != 1))
                {
                    printf("\nLoopback source: %08lx:%08lx:%08lx:%08lx\n",
                           source[0], source[1], source[2], source[3]);
                    error_counter++;
                }
                nx_packet_release(my_packet);
            }
        }
        else if (my_packet != NX_NULL)
            nx_packet_release(my_packet);
        if (status != NX_SUCCESS)
        {
            printf("\nLoopback send/receive status: %u\n", status);
            error_counter++;
        }
    }
    else
        error_counter++;
#endif

    /* A destination with no matching source or default router must fail
       before consuming the caller's packet.  */
    dest_addr.nxd_ip_version = NX_IP_VERSION_V6;
    dest_addr.nxd_ip_address.v6[0] = 0x40010000;
    dest_addr.nxd_ip_address.v6[1] = 0;
    dest_addr.nxd_ip_address.v6[2] = 0;
    dest_addr.nxd_ip_address.v6[3] = 1;
    status = nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, NX_WAIT_FOREVER);
    if (status == NX_SUCCESS)
    {
        sent_packet = my_packet;
        status = _nxde_ip_raw_packet_send(&ip_1, &my_packet, &dest_addr,
                                          NX_IP_RAW >> 16, 0x80, NX_IP_NORMAL);
        if ((status != NX_NO_INTERFACE_ADDRESS) || (my_packet != sent_packet))
        {
            printf("\nNo-source status: %u packet retained: %u\n",
                   status, my_packet == sent_packet);
            error_counter++;
        }
        if (my_packet == sent_packet)
            nx_packet_release(my_packet);
    }
    else
        error_counter++;

    /* Allocate a packet.  */
    status = nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, 2 * NX_IP_PERIODIC_RATE);
    if (status != NX_SUCCESS)
        error_counter++;

    /* Write ABCs into the packet payload!  */
    status = nx_packet_data_append(my_packet, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28, &pool_0, 2 * NX_IP_PERIODIC_RATE);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    /* Capture the outgoing raw IPv6 header at the driver.  */
    advanced_packet_process_callback = raw_packet_process;
    status =  nxd_ip_raw_packet_send(&ip_1, my_packet, &ipv6_addr_0, NX_IP_RAW >> 16, 1, 0x1B8);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

#ifndef NX_DISABLE_IPV4
    /* Allocate another packet.  */
    status =  nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, TX_WAIT_FOREVER);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    /* Write ABCs into the packet payload!  */
    status = nx_packet_data_append(my_packet, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28, &pool_0, 2 * NX_IP_PERIODIC_RATE);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    dest_addr.nxd_ip_version = NX_IP_VERSION_V4;
    dest_addr.nxd_ip_address.v4 = IP_ADDRESS(1, 2, 3, 9);

    /* Send the second raw IP packet.  */
    status =  nxd_ip_raw_packet_send(&ip_1, my_packet, &dest_addr, NX_IP_RAW >> 16, 0x80, NX_IP_NORMAL);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;
#endif

    /* Allocate another packet.  */
    status =  nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, TX_WAIT_FOREVER);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    /* Write ABCs into the packet payload!  */
    status = nx_packet_data_append(my_packet, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28, &pool_0, 2 * NX_IP_PERIODIC_RATE);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    
    /* Send the third raw IP packet.  */
    status =  nxd_ip_raw_packet_send(&ip_1, my_packet, &ipv6_addr_0, NX_IP_RAW >> 16, 2, 0x20);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    /* Allocate a packet.  */
    status = nx_packet_allocate(&pool_0, &my_packet, NX_UDP_PACKET, 2 * NX_IP_PERIODIC_RATE);
    if (status != NX_SUCCESS)
        error_counter++;

    /* Write ABCs into the packet payload!  */
    status = nx_packet_data_append(my_packet, "ABCDEFGHIJKLMNOPQRSTUVWXYZ  ", 28, &pool_0, 2 * NX_IP_PERIODIC_RATE);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    /* Send the raw IP packet using API without error checking.  */
    status =  _nxd_ip_raw_packet_send(&ip_1, my_packet, &ipv6_addr_0, NX_IP_RAW >> 16, 0, NX_IP_NORMAL);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;

    tx_thread_sleep(3 * NX_IP_PERIODIC_RATE);

    advanced_packet_process_callback = NX_NULL;
    if ((raw_source_seen == 0) || (raw_source_mismatch != 0))
    {
        printf("\nRaw IPv6 source check: seen=%lu mismatch=%lu source=%08lx:%08lx:%08lx:%08lx\n",
               raw_source_seen, raw_source_mismatch,
               raw_source[0], raw_source[1], raw_source[2], raw_source[3]);
        error_counter++;
    }

    if ((raw_source_seen != 3) || (raw_hop_limits[0] != 1) ||
        (raw_hop_limits[1] != 2) ||
        (raw_hop_limits[2] != ip_1.nx_ipv6_hop_limit))
    {
        printf("\nRaw IPv6 hop limit check: seen=%lu limits=%lu,%lu,%lu default=%lu\n",
               raw_source_seen, raw_hop_limits[0], raw_hop_limits[1],
               raw_hop_limits[2], ip_1.nx_ipv6_hop_limit);
        error_counter++;
    }

    if ((raw_traffic_classes[0] != 0xB8) || (raw_traffic_classes[1] != 0x20) ||
        (raw_traffic_classes[2] != 0))
    {
        printf("\nRaw IPv6 traffic class check: classes=%02lx,%02lx,%02lx\n",
               raw_traffic_classes[0], raw_traffic_classes[1], raw_traffic_classes[2]);
        error_counter++;
    }

#if (NX_MAX_PHYSICAL_INTERFACES > 1) && (NX_MAX_IPV6_ADDRESSES >= 3)
    if (secondary_index < NX_MAX_IPV6_ADDRESSES)
        raw_multicast_test(secondary_index);
#endif

    status =  nx_ip_raw_packet_disable(&ip_0);

    /* Check status.  */
    if (status != NX_SUCCESS)
        error_counter++;


}

static UINT raw_packet_process(NX_IP *ip_ptr, NX_PACKET *packet_ptr, UINT *operation_ptr, UINT *delay_ptr)
{
NX_IPV6_HEADER *ipv6_header;
ULONG           word_0;
ULONG           word_1;

    if ((ip_ptr != &ip_1) ||
        (packet_ptr -> nx_packet_ip_version != NX_IP_VERSION_V6) ||
        (packet_ptr -> nx_packet_length < sizeof(NX_IPV6_HEADER)))
        return(NX_TRUE);

    ipv6_header = (NX_IPV6_HEADER *)packet_ptr -> nx_packet_prepend_ptr;
    word_1 = ipv6_header -> nx_ip_header_word_1;
    NX_CHANGE_ULONG_ENDIAN(word_1);

    if (((word_1 >> 8) & 0xFF) == (NX_IP_RAW >> 16))
    {
        if (raw_source_seen < 3)
        {
            word_0 = ipv6_header -> nx_ip_header_word_0;
            NX_CHANGE_ULONG_ENDIAN(word_0);
            raw_traffic_classes[raw_source_seen] = (word_0 >> 20) & 0xFFUL;
            raw_hop_limits[raw_source_seen] = word_1 & 0xFFUL;
        }

        raw_source[0] = ipv6_header -> nx_ip_header_source_ip[0];
        raw_source[1] = ipv6_header -> nx_ip_header_source_ip[1];
        raw_source[2] = ipv6_header -> nx_ip_header_source_ip[2];
        raw_source[3] = ipv6_header -> nx_ip_header_source_ip[3];
        NX_IPV6_ADDRESS_CHANGE_ENDIAN(raw_source);
        raw_source_seen++;
        if ((raw_source[0] != ipv6_addr_1.nxd_ip_address.v6[0]) ||
            (raw_source[1] != ipv6_addr_1.nxd_ip_address.v6[1]) ||
            (raw_source[2] != ipv6_addr_1.nxd_ip_address.v6[2]) ||
            (raw_source[3] != ipv6_addr_1.nxd_ip_address.v6[3]))
            raw_source_mismatch++;
    }

    return(NX_TRUE);
}

/* Record the test multicast packets at the outgoing driver's entry point.  */
static VOID raw_multicast_driver(NX_IP_DRIVER *driver_req)
{
NX_IPV6_HEADER header;

    if ((driver_req -> nx_ip_driver_command == NX_LINK_PACKET_SEND) &&
        (driver_req -> nx_ip_driver_physical_address_msw == 0x00003333UL) &&
        (driver_req -> nx_ip_driver_physical_address_lsw == RAW_MULTICAST_GROUP_ID))
    {
        memcpy(&header, driver_req -> nx_ip_driver_packet -> nx_packet_ip_header, sizeof(header));
        NX_CHANGE_ULONG_ENDIAN(header.nx_ip_header_word_1);

        if (((header.nx_ip_header_word_1 >> 8) & 0xFFUL) == (NX_IP_RAW >> 16))
        {
            raw_multicast_source = header.nx_ip_header_source_ip[0];
            NX_CHANGE_ULONG_ENDIAN(raw_multicast_source);
            raw_multicast_interface = driver_req -> nx_ip_driver_interface -> nx_interface_index;
            raw_multicast_seen++;
            nx_packet_transmit_release(driver_req -> nx_ip_driver_packet);
            driver_req -> nx_ip_driver_status = NX_SUCCESS;
            return;
        }
    }

    _nx_ram_network_driver_1500(driver_req);
}

#if (NX_MAX_PHYSICAL_INTERFACES > 1) && (NX_MAX_IPV6_ADDRESSES >= 3)
/* Verify the default and explicitly selected multicast source and interface.  */
static VOID raw_multicast_test(UINT secondary_index)
{
NXD_ADDRESS destination;
NX_PACKET  *packet;
ULONG       expected_source;
UINT        expected_interface;
UINT        status;

    destination.nxd_ip_version = NX_IP_VERSION_V6;
    destination.nxd_ip_address.v6[0] = 0xFF150000UL;
    destination.nxd_ip_address.v6[1] = 0;
    destination.nxd_ip_address.v6[2] = 0;
    destination.nxd_ip_address.v6[3] = RAW_MULTICAST_GROUP_ID;

#ifdef NX_ENABLE_IPV6_MULTICAST
    /* Receiving the group on interface 1 must not change the default send.  */
    status = nxd_ipv6_multicast_interface_join(&ip_1, &destination, 1);
    if (status != NX_SUCCESS)
    {
        printf("\nRaw IPv6 multicast join status: %u\n", status);
        error_counter++;
        return;
    }
#endif

    raw_multicast_seen = 0;
    for (expected_interface = 0; expected_interface < 2; expected_interface++)
    {
        status = nx_packet_allocate(&pool_0, &packet, NX_UDP_PACKET, NX_IP_PERIODIC_RATE);
        if (status != NX_SUCCESS)
        {
            error_counter++;
            return;
        }

        if (expected_interface == 0)
        {
            expected_source = ipv6_addr_wrong.nxd_ip_address.v6[0];
            status = nxd_ip_raw_packet_send(&ip_1, packet, &destination,
                                            NX_IP_RAW >> 16, 0x80, NX_IP_NORMAL);
        }
        else
        {
            expected_source = ip_1.nx_ipv6_address[secondary_index].nxd_ipv6_address[0];
            status = nxd_ip_raw_packet_source_send(&ip_1, packet, &destination, secondary_index,
                                                   NX_IP_RAW >> 16, 0x80, NX_IP_NORMAL);
        }

        if (status != NX_SUCCESS)
            nx_packet_release(packet);

        if ((status != NX_SUCCESS) || (raw_multicast_seen != expected_interface + 1) ||
            (raw_multicast_interface != expected_interface) || (raw_multicast_source != expected_source))
        {
            printf("\nRaw IPv6 multicast: status=%u sent=%u interface=%u expected=%u source=%08lx expected=%08lx\n",
                   status, raw_multicast_seen, raw_multicast_interface, expected_interface,
                   raw_multicast_source, expected_source);
            error_counter++;
        }
    }
}
#endif
#else

#ifdef CTEST
VOID test_application_define(void *first_unused_memory)
#else
void netx_ipv6_raw_packet_test_application_define(void *first_unused_memory)
#endif
{

    /* Print out test information banner.  */
    printf("NetX Test:   IPv6 Raw Packet Test......................................N/A\n");

    test_control_return(3);

}
#endif
