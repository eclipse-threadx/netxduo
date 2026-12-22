/***************************************************************************
 * Copyright (c) 2024 Microsoft Corporation
 * Copyright (c) 2025-present Eclipse ThreadX Contributors
 *
 * This program and the accompanying materials are made available under the
 * terms of the MIT License which is available at
 * https://opensource.org/licenses/MIT.
 *
 * SPDX-License-Identifier: MIT
 **************************************************************************/
// Portions of this file were generated with AI assistance.

/**************************************************************************/
/**************************************************************************/
/**                                                                       */
/** NetX MSRP Component                                                   */
/**                                                                       */
/**   Multiple Stream Registration Protocol (MSRP)                        */
/**                                                                       */
/**************************************************************************/
/**************************************************************************/

#include "nx_msrp.h"

#ifdef NX_ENABLE_VLAN

static NX_MSRP_ATTRIBUTE msrp_attribute_array[NX_MSRP_ATTRIBUTE_ARRAY_MAX_SIZE];

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_init                                        PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function initialize MSRP paramter.                             */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    msrp_ptr                              MSRP instance pointer         */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    None                                                                */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_srp_init                           Initialize SRP                */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_init(NX_MSRP *msrp_ptr)
{
    /* Initialize MSRP structure.*/
    msrp_ptr -> nx_msrp_participant.participant_type = NX_MRP_PARTICIPANT_MSRP;
    msrp_ptr -> nx_msrp_participant.protocol_version = NX_MRP_MSRP_PROTOCOL_VERSION;
    msrp_ptr -> nx_msrp_participant.indication_function = nx_msrp_indication_process;
    msrp_ptr -> nx_msrp_participant.unpack_function = nx_msrp_mrpdu_parse;
    msrp_ptr -> nx_msrp_participant.pack_function = nx_msrp_mrpdu_pack;

    msrp_ptr -> nx_msrp_participant.join_timer = NX_MRP_TIMER_JOIN;
    msrp_ptr -> nx_msrp_participant.leaveall_timer = NX_MRP_TIMER_LEAVEALL;

    msrp_ptr -> msrp_callback_data = NX_NULL;

    return(NX_MSRP_SUCCESS);
}

/* Return the key of a supported attribute in the participant's ordered list. */
static UCHAR *nx_msrp_attribute_key_get(NX_MSRP_ATTRIBUTE *attribute)
{
    UCHAR *key;

    switch (attribute -> mrp_attribute.attribute_type)
    {
    case NX_MSRP_TALKER_ADVERTISE_VECTOR:
        key = attribute -> msrp_attribute_union.talker_advertise.stream_id;
        break;

    case NX_MSRP_TALKER_DOMAIN_VECTOR:
        key = &attribute -> msrp_attribute_union.domain.sr_class_id;
        break;

    default:
        /* The remaining stored type is Listener. */
        key = attribute -> msrp_attribute_union.listener.stream_id;
        break;
    }

    return(key);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_attribute_find                              PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function finds an MSRP attribute. Create new one if nothing    */
/*    can be find.                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    attribute_ptr                         Attribute pointer             */
/*    attribute_type                        Attribute type                */
/*    attribute_value                       Attribute value               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_mrp_attribute_new                  Create new mrp attribute      */
/*    nx_msrp_attribute_key_get             Get attribute lookup key     */
/*    memcpy                                Standard library function     */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_register_stream_request       MSRP register stream requset  */
/*    nx_msrp_register_attach_request       MSRP register stream attach   */
/*    nx_msrp_deregister_stream_request     MSRP deregister stream requset*/
/*    nx_msrp_deregister_attach_request     MSRP deregister stream attach */
/*    nx_msrp_register_domain_request       MSRP register domain requset  */
/*    nx_msrp_deregister_domain_request     MSRP deregister domain requset*/
/*    nx_msrp_mrpdu_parse                   MSRP parse MRP date unit      */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_attribute_find(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE **attribute_ptr, UCHAR attribute_type, UCHAR *attribute_value)
{
NX_MRP_ATTRIBUTE **link = &participant -> inused_head;
NX_MRP_ATTRIBUTE  *current;
NX_MRP_ATTRIBUTE  *entry;
UINT               key_length;
INT                difference;

    if (attribute_type == NX_MSRP_TALKER_DOMAIN_VECTOR)
    {
        key_length = 1U;
    }
    else if ((attribute_type == NX_MSRP_TALKER_ADVERTISE_VECTOR) ||
             (attribute_type == NX_MSRP_TALKER_LISTENER_VECTOR))
    {
        key_length = STREAM_ID_SIZE;
    }
    else
    {
        *attribute_ptr = NX_NULL;
        return(NX_MSRP_ATTRIBUTE_TYPE_ERROR);
    }

    /* Find the first entry at or after the requested type and key. */
    current = *link;
    while ((current != NX_NULL) && (current -> attribute_type <= attribute_type))
    {
        if (current -> attribute_type == attribute_type)
        {
            difference = memcmp(attribute_value, nx_msrp_attribute_key_get((NX_MSRP_ATTRIBUTE *)current), key_length);
            if (difference == 0)
            {
                *attribute_ptr = current;
                return(NX_MSRP_ATTRIBUTE_FOUND);
            }
            if (difference < 0)
            {
                break;
            }
        }
        link = &current -> next;
        current = *link;
    }

    entry = nx_mrp_attribute_new(mrp, participant, &msrp_attribute_array[0].mrp_attribute,
                                 sizeof(NX_MSRP_ATTRIBUTE), NX_MSRP_ATTRIBUTE_ARRAY_MAX_SIZE);
    *attribute_ptr = entry;
    if (entry == NX_NULL)
    {
        return(NX_MSRP_ATTRIBUTE_FIND_ERROR);
    }

    entry -> attribute_type = attribute_type;
    (void)memcpy(nx_msrp_attribute_key_get((NX_MSRP_ATTRIBUTE *)entry), attribute_value, key_length); /* Use case of memcpy is verified. */
    entry -> next = current;
    *link = entry;

    return(NX_MSRP_ATTRIBUTE_NEW);
}


/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_register_stream_request                     PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function register stream request.                              */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    talker_advertise                      Talker advertise properties   */
/*    attribute_type                        Attribute type                */
/*    new_request                           Create new request            */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_attribute_find                Find MSRP attribute           */
/*    nx_mrp_event_process                  Process mrp_event             */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_srp_talker_start                   Start SRP talker              */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_register_stream_request(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MSRP_TALKER_ADVERTISE *talker_advertise, UINT new_request)
{
NX_MRP_ATTRIBUTE *attribute = NX_NULL;
UINT              status;
UCHAR            *attribute_value;
UCHAR             attribute_type;
UCHAR             mrp_event;

    if (new_request)
    {

        mrp_event = NX_MRP_EVENT_NEW;
    }
    else
    {

        mrp_event = NX_MRP_EVENT_JOIN;
        return(NX_MSRP_EVENT_NOT_SUPPORTED);
    }

    attribute_type = NX_MSRP_TALKER_ADVERTISE_VECTOR;

    attribute_value = talker_advertise -> stream_id;

    /* Get mrp mutex. */
    tx_mutex_get(&mrp -> mrp_mutex, NX_WAIT_FOREVER);

    status = nx_msrp_attribute_find(mrp, participant,  &attribute, attribute_type, attribute_value);

    if (attribute != NX_NULL)
    {

        attribute -> attribute_type = NX_MSRP_TALKER_ADVERTISE_VECTOR;

        memcpy(&(((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.talker_advertise),
                 talker_advertise, sizeof(NX_MSRP_TALKER_ADVERTISE)); /* use case of memcpy is verified. */

        ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 0;

        status = nx_mrp_event_process(mrp, participant, attribute, mrp_event);
    }
    else
    {
        status = NX_MSRP_ATTRIBUTE_FIND_ERROR;
    }

    /* Release the mutex.  */
    tx_mutex_put(&(mrp -> mrp_mutex));
    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_register_attach_request                     PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function register stream attach request.                       */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    stream_id                             Stream ID                     */
/*    fourpacked_value                      fourpacked value              */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_attribute_find                Find MSRP attribute           */
/*    nx_mrp_event_process                  Process mrp_event             */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_register_stream_indication    Indication MSRP register      */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_register_attach_request(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, UCHAR *stream_id, UINT mrp_event, UCHAR fourpacked_value)
{
NX_MRP_ATTRIBUTE *attribute = NX_NULL;
UINT              status;
UCHAR             attribute_type = NX_MSRP_TALKER_LISTENER_VECTOR;

    /* Get mutex. */
    tx_mutex_get(&mrp -> mrp_mutex, NX_WAIT_FOREVER);

    status = nx_msrp_attribute_find(mrp, participant, &attribute, attribute_type, stream_id);

    if (attribute != NX_NULL)
    {

        attribute -> attribute_type = NX_MSRP_TALKER_LISTENER_VECTOR;

        memcpy(((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.stream_id,
                stream_id, 8); /* use case of memcpy is verified. */

        ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 0;

        ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.fourpacked_event = fourpacked_value;

        status = nx_mrp_event_process(mrp, participant, attribute, (UCHAR)mrp_event);
    }
    else
    {
        status = NX_MSRP_ATTRIBUTE_FIND_ERROR;
    }

    /* Release the mutex.  */
    tx_mutex_put(&(mrp -> mrp_mutex));
    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_deregister_stream_request                   PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function deregister stream request.                            */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    stream_id                             Stream ID                     */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_attribute_find                Find MSRP attribute           */
/*    nx_mrp_event_process                  Process mrp_event             */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_srp_talker_stop                    Stop SRP talker               */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_deregister_stream_request(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, UCHAR *stream_id)
{
UINT              status;
NX_MRP_ATTRIBUTE *attribute = NX_NULL;
UINT              mrp_event = NX_MRP_EVENT_LV;
UCHAR             attribute_type = NX_MSRP_TALKER_ADVERTISE_VECTOR;

    /* Get mutex. */
    tx_mutex_get(&mrp -> mrp_mutex, NX_WAIT_FOREVER);

    status = nx_msrp_attribute_find(mrp, participant, &attribute, attribute_type, stream_id);

    if (status == NX_MSRP_ATTRIBUTE_FOUND)
    {
        ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 0;

        status = nx_mrp_event_process(mrp, participant, attribute, (UCHAR)mrp_event);
    }
    else
    {
        status = NX_MSRP_ATTRIBUTE_FIND_ERROR;
    }

    /* Release the mutex.  */
    tx_mutex_put(&(mrp -> mrp_mutex));
    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_deregister_attach_request                   PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function deregister stream attach request.                     */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    stream_id                             Stream ID                     */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_attribute_find                Find MSRP attribute           */
/*    nx_mrp_event_process                  Process MRP mrp_event         */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_deregister_stream_indication  receive deregister stream     */
/*    nx_srp_listener_stop                  Stop SRP listener             */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_deregister_attach_request(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, UCHAR *stream_id)
{
UINT              status;
NX_MRP_ATTRIBUTE *attribute = NX_NULL;
UINT              mrp_event = NX_MRP_EVENT_LV;
UCHAR             attribute_type = NX_MSRP_TALKER_LISTENER_VECTOR;

    /* Get mrp mutex. */
    tx_mutex_get(&mrp -> mrp_mutex, NX_WAIT_FOREVER);

    status = nx_msrp_attribute_find(mrp, participant, &attribute, attribute_type, stream_id);

    if (status == NX_MSRP_ATTRIBUTE_FOUND)
    {

        ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 0;

        status = nx_mrp_event_process(mrp, participant, attribute, (UCHAR)mrp_event);
    }
    else
    {
        status = NX_MSRP_ATTRIBUTE_FIND_ERROR;
    }

    /* Release the mutex.*/
    tx_mutex_put(&(mrp -> mrp_mutex));
    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_register_domain_request                     PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function register domain request.                              */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    domain                                Stream properties             */
/*    new_request                           Create new request            */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_attribute_find                Find MSRP attribute           */
/*    nx_mrp_event_process                  Process MRP mrp_event             */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_srp_talker_start                   Start SRP talker              */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_register_domain_request(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MSRP_DOMAIN *domain, UINT new_request)
{

NX_MRP_ATTRIBUTE *attribute = NX_NULL;
UINT              mrp_event;
UINT              status;


    if (new_request)
    {
        mrp_event = NX_MRP_EVENT_NEW;
    }
    else
    {
        mrp_event = NX_MRP_EVENT_JOIN;
        return(NX_MSRP_EVENT_NOT_SUPPORTED);
    }

    /* Get mutex. */
    tx_mutex_get(&mrp -> mrp_mutex, NX_WAIT_FOREVER);

    status = nx_msrp_attribute_find(mrp, participant, &attribute, NX_MSRP_TALKER_DOMAIN_VECTOR, &domain -> sr_class_id);

    if (attribute == NX_NULL)
    {
        status = NX_MSRP_ATTRIBUTE_FIND_ERROR;
    }
    else if (status == NX_MSRP_ATTRIBUTE_NEW)
    {

        attribute -> attribute_type = NX_MSRP_TALKER_DOMAIN_VECTOR;

        memcpy(&(((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain),
               domain, sizeof(NX_MSRP_DOMAIN)); /* use case of memcpy is verified. */

        ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 0;

        status = nx_mrp_event_process(mrp, participant, attribute, (UCHAR)mrp_event);
    }
    else
    {
        status = NX_MSRP_SUCCESS;
    }

    /* Release the mutex.  */
    tx_mutex_put(&(mrp -> mrp_mutex));
    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_deregister_domain_request                   PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function deregister domain request.                            */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    domain                                Stream properties             */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_attribute_find                Find MSRP attribute           */
/*    nx_mrp_event_process                  Process MRP mrp_event         */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_srp_talker_stop                    Stop SRP talker               */
/*    nx_srp_listener_stop                  Stop SRP listener             */
/*    nx_msrp_deregister_domain_indication  Deregister MSRP domain        */
/*                                          indication                    */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_deregister_domain_request(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MSRP_DOMAIN *domain)
{

NX_MRP_ATTRIBUTE *attribute = NX_NULL;
UINT              mrp_event = NX_MRP_EVENT_LV;
UINT              status;

    /* Get mutex. */
    tx_mutex_get(&mrp -> mrp_mutex, NX_WAIT_FOREVER);

    status = nx_msrp_attribute_find(mrp, participant, &attribute, NX_MSRP_TALKER_DOMAIN_VECTOR, &domain -> sr_class_id);

    if (status == NX_MSRP_ATTRIBUTE_FOUND)
    {

        ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 0;

        status = nx_mrp_event_process(mrp, participant, attribute, (UCHAR)mrp_event);
    }
    else
    {
        status = NX_MSRP_ATTRIBUTE_FIND_ERROR;
    }

    /* Release the mutex.  */
    tx_mutex_put(&(mrp -> mrp_mutex));
    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_register_stream_indication                  PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function register stream indication.                           */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    indication_type                       Indication type               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_register_attach_request       MSRP register attach request  */
/*    event_callback                        Application callback          */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_indication_process            Process MSRP indication       */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_register_stream_indication(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, UINT indication_type)
{
UINT                  status;
UCHAR                *stream_id;
NX_MRP_EVENT_CALLBACK event_callback;


    if (((NX_MSRP *)participant) -> listener_enable)
    {

        event_callback = ((NX_MSRP *)participant) -> msrp_event_callback;


        if (event_callback != NX_NULL)
        {

            status = event_callback(participant, attribute, (UCHAR)indication_type, ((NX_MSRP *)participant) -> msrp_callback_data);

            /* Listener receives register stream idication, then starts to register attach request*/
            if (status == NX_MSRP_SUCCESS)
            {

                stream_id = ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.talker_advertise.stream_id;

                status = nx_msrp_register_attach_request(mrp, participant, stream_id, indication_type, NX_MSRP_FOURPACKED_READY);
            }
        }
        else
        {
            stream_id = ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.talker_advertise.stream_id;

            ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.fourpacked_event = NX_MSRP_FOURPACKED_READY;

            status = nx_msrp_register_attach_request(mrp, participant, stream_id, indication_type, NX_MSRP_FOURPACKED_READY);
        }
    }
    else
    {

        return(NX_MSRP_LISTENER_NOT_ENABLED);
    }

    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_deregister_stream_indication                PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function deregister stream indication.                         */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    indication_type                       Indication type               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_deregister_attach_request     MSRP deregister attach request*/
/*    event_callback                        Application callback          */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_indication_process            Process MSRP indication       */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_deregister_stream_indication(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, UCHAR indication_type)
{

UINT                  status;
NX_MRP_EVENT_CALLBACK event_callback;

event_callback             = ((NX_MSRP *)participant) -> msrp_event_callback;
UCHAR *stream_id;

    if (event_callback)
    {

        status = event_callback(participant, attribute, indication_type, ((NX_MSRP *)participant) -> msrp_callback_data);

        if (status)
        {
            return(status);
        }

        stream_id = ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.talker_advertise.stream_id;

        /*Listener Receive deregister indication, send deregister attach*/
        nx_msrp_deregister_attach_request(mrp, participant, stream_id);
    }

    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_register_attach_indication                  PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function register attach indication.                           */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    indication_type                       Indication type               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    event_callback                        Application callback          */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_indication_process            Process MSRP indication       */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_register_attach_indication(NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, UCHAR indication_type)
{
UINT                  status = NX_MSRP_SUCCESS;
NX_MRP_EVENT_CALLBACK event_callback;

    event_callback = ((NX_MSRP *)participant) -> msrp_event_callback;

    if (event_callback != NX_NULL)
    {

        status = event_callback(participant, attribute, indication_type, ((NX_MSRP *)participant) -> msrp_callback_data);
    }

    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_deregister_attach_indication                PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function deregister attach indication.                         */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    indication_type                       Indication type               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    event_callback                        Application callback          */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_indication_process            Process MSRP indication       */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_deregister_attach_indication(NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, UCHAR indication_type)
{
UINT                  status = NX_MSRP_SUCCESS;
NX_MRP_EVENT_CALLBACK event_callback;

    event_callback = ((NX_MSRP *)participant) -> msrp_event_callback;

    if (event_callback != NX_NULL)
    {

        status = event_callback(participant, attribute, indication_type, ((NX_MSRP *)participant) -> msrp_callback_data);
    }

    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_register_domain_indication                  PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function register domain indication.                           */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    indication_type                       Indication type               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    event_callback                        Application callback          */
/*    nx_msrp_register_domain_request       MSRP register domain request  */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_indication_process            Process MSRP indication       */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_register_domain_indication(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, UCHAR indication_type)
{
UINT                  status;
NX_MRP_EVENT_CALLBACK event_callback;

event_callback             = ((NX_MSRP *)participant) -> msrp_event_callback;
NX_MSRP_DOMAIN *domain;


    if (event_callback != NX_NULL)
    {
        status = event_callback(participant, attribute, indication_type, ((NX_MSRP *)participant) -> msrp_callback_data);

        if (status != NX_MSRP_SUCCESS)
        {
            return(status);
        }

        domain = &(((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain);

        nx_msrp_register_domain_request(mrp, participant, domain, NX_MSRP_ACTION_NEW);
    }

    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_deregister_domain_indication                PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function deregister domain indication.                         */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    indication_type                       Indication type               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    event_callback                        Application callback          */
/*    nx_msrp_deregister_domain_request     MSRP deregister domain request*/
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_indication_process            Process MSRP indication       */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_deregister_domain_indication(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, UCHAR indication_type)
{
UINT                  status = NX_MSRP_SUCCESS;
NX_MRP_EVENT_CALLBACK event_callback;

event_callback             = ((NX_MSRP *)participant) -> msrp_event_callback;
NX_MSRP_DOMAIN *domain;

    if (event_callback)
    {
        status = event_callback(participant, attribute, indication_type, ((NX_MSRP *)participant) -> msrp_callback_data);

        if (status != NX_MSRP_SUCCESS)
        {
            return(status);
        }

        domain = &(((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain);

        nx_msrp_deregister_domain_request(mrp, participant, domain);
    }

    return(status);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_indication_process                          PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function process MSRP indication.                              */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    indication_type                       Indication type               */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_register_stream_indication    MSRP register stream indicate */
/*    nx_msrp_deregister_stream_indication  MSRP deregister srteam        */
/*                                          indicate                      */
/*    nx_msrp_register_attach_indication    MSRP register attach indicate */
/*    nx_msrp_deregister_attach_indication  MSRP deregister attach        */
/*                                          indicate                      */
/*    nx_msrp_register_domain_indication    MSRP register domain indicate */
/*    nx_msrp_deregister_domain_indication  MSRP deregister domain        */
/*                                          indicate                      */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_mrp_registrar_event_process        Process registrar mrp_event   */
/*    nx_mrp_attribute_evict                Evict MRP attribute           */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_indication_process(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, UCHAR indication_type)
{

UINT status;


    switch (attribute -> attribute_type)
    {
    case NX_MSRP_TALKER_ADVERTISE_VECTOR:

        if (indication_type == NX_MRP_INDICATION_NEW || indication_type == NX_MRP_INDICATION_JOIN)
        {
            {
                ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 1;

                status = nx_msrp_register_stream_indication(mrp, participant, attribute, indication_type);

                if (status != NX_MSRP_SUCCESS)
                {
                    ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 0;
                }
            }
        }
        else if (indication_type == NX_MRP_INDICATION_LV)
        {
            {
                ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 1;

                status = nx_msrp_deregister_stream_indication(mrp, participant, attribute, indication_type);
            }
        }
        else
        {

            status = NX_MSRP_INDICATION_TYPE_ERROR;
        }

        break;

    case NX_MSRP_TALKER_LISTENER_VECTOR:

        if (indication_type == NX_MRP_INDICATION_NEW || indication_type == NX_MRP_INDICATION_JOIN)
        {
            {
                if (((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.fourpacked_event >= NX_MSRP_FOURPACKED_READY)
                {
                    status = nx_msrp_register_attach_indication(participant, attribute, indication_type);

                    ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 1;
                }
            }
        }
        else if (indication_type == NX_MRP_INDICATION_LV)
        {
            {

                if (((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.fourpacked_event >= NX_MSRP_FOURPACKED_READY)
                {
                    status = nx_msrp_deregister_attach_indication(participant, attribute, indication_type);

                    ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 1;
                }
            }
        }
        else
        {

            status = NX_MSRP_INDICATION_TYPE_ERROR;
        }

        break;

    case NX_MSRP_TALKER_DOMAIN_VECTOR:

        if (indication_type == NX_MRP_INDICATION_NEW || indication_type == NX_MRP_INDICATION_JOIN)
        {
            {
                ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 1;

                status = nx_msrp_register_domain_indication(mrp, participant, attribute, indication_type);
            }
        }
        else if (indication_type == NX_MRP_INDICATION_LV)
        {
            {
                ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 1;

                status = nx_msrp_deregister_domain_indication(mrp, participant, attribute, indication_type);
            }
        }
        else
        {
            status = NX_MSRP_INDICATION_TYPE_ERROR;
        }

        break;

    case NX_MSRP_TALKER_FAILED_VECTOR:

        break;

    default:

        status = NX_MSRP_ATTRIBUTE_TYPE_ERROR;
        break;
    }

    return(status);
}

/* Read the fields following StreamID in a 25-byte Talker Advertise FirstValue. */
static void nx_msrp_talker_advertise_decode(NX_MSRP_TALKER_ADVERTISE *talker, const UCHAR *value)
{
    (void)memcpy(talker -> dest_addr, &value[8], sizeof(talker -> dest_addr)); /* Use case of memcpy is verified. */
    talker -> vlan_identifier = (USHORT)(((UINT)value[14] << 8) | (UINT)value[15]);
    talker -> max_frame_size = (USHORT)(((UINT)value[16] << 8) | (UINT)value[17]);
    talker -> max_interval_frames = (USHORT)(((UINT)value[18] << 8) | (UINT)value[19]);
    talker -> priority = (UCHAR)((UINT)value[20] >> 5) & 7U;
    talker -> rank = (UCHAR)(((UINT)value[20] >> 4) & 1U);
    talker -> reserved = 0U;
    talker -> accumulated_latency = (UINT)(((ULONG)value[21] << 24) | ((ULONG)value[22] << 16) |
                                           ((ULONG)value[23] << 8) | (ULONG)value[24]);
}

/* Write the 25-byte Talker Advertise FirstValue in network byte order. */
static void nx_msrp_talker_advertise_encode(const NX_MSRP_TALKER_ADVERTISE *talker, UCHAR *value)
{
    (void)memcpy(value, talker -> stream_id, sizeof(talker -> stream_id)); /* Use case of memcpy is verified. */
    (void)memcpy(&value[8], talker -> dest_addr, sizeof(talker -> dest_addr)); /* Use case of memcpy is verified. */
    value[14] = (UCHAR)((UINT)talker -> vlan_identifier >> 8);
    value[15] = (UCHAR)talker -> vlan_identifier;
    value[16] = (UCHAR)((UINT)talker -> max_frame_size >> 8);
    value[17] = (UCHAR)talker -> max_frame_size;
    value[18] = (UCHAR)((UINT)talker -> max_interval_frames >> 8);
    value[19] = (UCHAR)talker -> max_interval_frames;
    value[20] = (UCHAR)(((UINT)talker -> priority << 5) | ((UINT)talker -> rank << 4));
    value[21] = (UCHAR)((ULONG)talker -> accumulated_latency >> 24);
    value[22] = (UCHAR)((ULONG)talker -> accumulated_latency >> 16);
    value[23] = (UCHAR)((ULONG)talker -> accumulated_latency >> 8);
    value[24] = (UCHAR)talker -> accumulated_latency;
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_mrpdu_parse                                 PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function parse MRP data unit.                                  */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    packet_ptr                            Packet pointer                */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_msrp_attribute_find                MSRP attribute traverse       */
/*    memcpy                                standard library              */
/*                                                                        */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_mrp_registrar_event_process        Process registrar mrp_event   */
/*    nx_mrp_attribute_evict                Evict MRP attribute           */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_mrpdu_parse(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_PACKET *packet_ptr)
{
UINT                      status;
NX_MRP_ATTRIBUTE         *attribute = NX_NULL;
UCHAR                     attribute_type;
UINT                      attribute_type_index;
UCHAR                     mrp_event;
UCHAR                     is_end = 0;
UINT                      attribute_list_length_index;
USHORT                    num_of_value;
UINT                      num_of_value_index;
UINT                      first_value_index;
UCHAR                     lva_event;
UCHAR                     three_packed_event;
USHORT                    attribute_list_length;
UINT                      attribute_list_end;
UINT                      attribute_length;
UINT                      events_index;
UINT                      events_length;
UCHAR                    *first_value;
UCHAR                    *data_ptr = packet_ptr -> nx_packet_prepend_ptr;
ULONG                     packet_length = packet_ptr -> nx_packet_length;


    /* The MRPDU must be held in one packet.  */
    if ((ULONG)(packet_ptr -> nx_packet_append_ptr - data_ptr) < packet_length)
    {
        return(NX_MSRP_NOT_SUPPORTED);
    }

    if (packet_length == 0)
    {
        return(NX_INVALID_PACKET);
    }

    if (*data_ptr != 0)
    {
        return(NX_MSRP_VERSION_NOT_SUPPORTED);
    }


    attribute_type_index = 1;


    while (is_end == 0)
    {

        /* The message header and the vector header must be in the packet.  */
        if ((packet_length - attribute_type_index) < 6)
        {
            return(NX_INVALID_PACKET);
        }

        num_of_value_index = attribute_type_index + 4;
        attribute_list_length_index = attribute_type_index + 2;

        lva_event = *(data_ptr + num_of_value_index) >> 5;
        num_of_value = (USHORT)((((UINT)data_ptr[num_of_value_index] & 0x1FU) << 8) |
                                (UINT)data_ptr[num_of_value_index + 1U]);

        /* FirstValue follows the message header and vector header. */
        first_value_index = attribute_type_index + 6;

        if (num_of_value > 1)
        {

            return(NX_MSRP_NOT_SUPPORTED);
        }

        attribute_type = *(data_ptr + attribute_type_index);

        attribute_list_length = (USHORT)(*(data_ptr + attribute_list_length_index) << 8 | *(data_ptr + attribute_list_length_index + 1));

        /* The attribute list must be in the packet.  */
        if (attribute_list_length > (packet_length - attribute_list_length_index - 2))
        {
            return(NX_INVALID_PACKET);
        }

        attribute_list_end = attribute_list_length_index + 2 + attribute_list_length;


        if (num_of_value != 0U)
        {
            events_length = 1U;
            switch (attribute_type)
            {
            case NX_MSRP_TALKER_ADVERTISE_VECTOR:
                attribute_length = NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH;
                break;

            case NX_MSRP_TALKER_FAILED_VECTOR:
                attribute_length = NX_MSRP_TALKER_FAILED_ATTRIBUTE_LENGTH;
                break;

            case NX_MSRP_TALKER_LISTENER_VECTOR:
                attribute_length = NX_MSRP_LISTENER_ATTRIBUTE_LENGTH;
                events_length = 2U;
                break;

            case NX_MSRP_TALKER_DOMAIN_VECTOR:
                attribute_length = NX_MSRP_DOMAIN_ATTRIBUTE_LENGTH;
                break;

            default:
                return(NX_MSRP_ATTRIBUTE_TYPE_ERROR);
            }

            /* The list must hold the vector header, FirstValue, events and EndMark. */
            if (((UINT)data_ptr[attribute_type_index + 1U] != attribute_length) ||
                ((UINT)attribute_list_length < (2U + attribute_length + events_length + 2U)))
            {
                return(NX_INVALID_PACKET);
            }

            events_index = first_value_index + attribute_length;
            three_packed_event = data_ptr[events_index];
            if (three_packed_event > 215U)
            {
                return(NX_INVALID_PACKET);
            }

            /* Talker Failed has no local attribute, so continue with the following message. */
            if (attribute_type != NX_MSRP_TALKER_FAILED_VECTOR)
            {
                first_value = &data_ptr[first_value_index];
                status = nx_msrp_attribute_find(mrp, participant, &attribute, attribute_type, first_value);
                if (attribute == NX_NULL)
                {
                    return(NX_MSRP_ATTRIBUTE_FIND_ERROR);
                }

                if (attribute_type == NX_MSRP_TALKER_LISTENER_VECTOR)
                {
                    ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.fourpacked_event =
                        (UCHAR)((UINT)data_ptr[events_index + 1U] / 64U);
                }
                else if (status == NX_MSRP_ATTRIBUTE_NEW)
                {
                    if (attribute_type == NX_MSRP_TALKER_ADVERTISE_VECTOR)
                    {
                        nx_msrp_talker_advertise_decode(&((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.talker_advertise, first_value);
                    }
                    else
                    {
                        /* Suppress the initial Domain indication until the listener is enabled. */
                        if (((NX_MSRP *)participant) -> listener_enable == 0U)
                        {
                            ((NX_MSRP_ATTRIBUTE *)attribute) -> indication_flag = 1U;
                        }

                        ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain.sr_class_priority = first_value[1];
                        ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain.sr_class_vid =
                            (USHORT)(((UINT)first_value[2] << 8) | (UINT)first_value[3]);
                    }
                }
                else
                {
                    /* Keep the FirstValue of an existing Talker Advertise or Domain. */
                }

                if (lva_event != 0U)
                {
                    mrp_event = NX_MRP_EVENT_RLA;
                    (void)nx_mrp_event_process(mrp, participant, attribute, mrp_event);
                }

                mrp_event = (UCHAR)((UINT)three_packed_event / 36U);
                status = nx_mrp_event_process(mrp, participant, attribute, mrp_event);
                if (status != NX_MSRP_SUCCESS)
                {
                    return(status);
                }
            }
        }

        /* The MRPDU ends with an end mark, or with the packet.  */
        if (((packet_length - attribute_list_end) < 2) ||
            ((*(data_ptr + attribute_list_end) == NX_MSRP_ATTRIBUTE_END_MASK) &&
             (*(data_ptr + attribute_list_end + 1) == NX_MSRP_ATTRIBUTE_END_MASK)))
        {

            is_end = 1;
        }
        else
        {

            attribute_type_index = attribute_list_end;
        }
    }

    return(NX_MSRP_SUCCESS);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_mrpdu_pack_attribute                        PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function pack attribute into MRP data unit.                    */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    participant                           MRP participant               */
/*    attribute                             Attribute                     */
/*    num_of_value                          Number of value               */
/*    threepacked_event                     Threepacked mrp_event         */
/*    fourpacked_event                      Fourpacked_event              */
/*    data_ptr                              Data pointer                  */
/*    length_ptr                            Length pointer                */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    memcpy                                standard library              */
/*                                                                        */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_msrp_mrpdu_pack                    MSRP pack MRP data unit       */
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_mrpdu_pack_attribute(NX_MRP_PARTICIPANT *participant, NX_MRP_ATTRIBUTE *attribute, USHORT num_of_value,
                                  UCHAR *threepacked_event, UCHAR *fourpacked_event, UCHAR *data_ptr, UINT *length_ptr)
{

UCHAR  threepacked_value[NX_MSRP_ATTRIBUTE_ARRAY_MAX_SIZE  / 4 / 3 + 1];
UCHAR  fourpacked_value[NX_MSRP_ATTRIBUTE_ARRAY_MAX_SIZE  / 4 / 3 + 1];
UINT   num_of_threepacked;
UINT   num_of_fourpacked;
UINT   i, index = 0;
UINT   lva_event = 0;
USHORT tmp;
USHORT attribute_list_length;

    /* Allowed max value of talker and listener.*/
    if (num_of_value > NX_MSRP_ATTRIBUTE_ARRAY_MAX_SIZE  / 4)
    {

        return(NX_MSRP_PARAMETER_ERROR);
    }

    if (participant -> leaveall.action == NX_MRP_ACTION_SLA)
    {

        lva_event = 1;

        /* Send only lva mrp_event, the attribute content will be null.*/
        if ((attribute -> applicant.action == NX_MRP_ACTION_NULL) || (attribute -> applicant.action > NX_MRP_ACTION_S_OPT))
        {

            num_of_value = 0;

            switch (attribute -> attribute_type)
            {

            case NX_MSRP_TALKER_ADVERTISE_VECTOR:

                *data_ptr++ = NX_MSRP_TALKER_ADVERTISE_VECTOR;
                *data_ptr++ = NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH;
                *data_ptr++ = 0;

                /* 4 = vectorhead + endmark.*/
                attribute_list_length = NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH + 4;
                *data_ptr++ = (UCHAR)attribute_list_length;
                tmp = (USHORT)(lva_event << 13 | num_of_value);
                *data_ptr++ = (UCHAR)(tmp >> 8);
                *data_ptr++ = (UCHAR)tmp;
                (void)memset(data_ptr, 0, attribute_list_length - 2U);
                /* 4 = attribute_type + attribute_length_attribute_list_length.*/
                *length_ptr = (UINT)(attribute_list_length + 4);

                break;

            case NX_MSRP_TALKER_LISTENER_VECTOR:

                *data_ptr++ = NX_MSRP_TALKER_LISTENER_VECTOR;
                *data_ptr++ = NX_MSRP_LISTENER_ATTRIBUTE_LENGTH;
                *data_ptr++ = 0;
                attribute_list_length = NX_MSRP_LISTENER_ATTRIBUTE_LENGTH + 4;
                *data_ptr++ = (UCHAR)attribute_list_length;
                tmp = (USHORT)(lva_event << 13 | num_of_value);
                *data_ptr++ = (UCHAR)(tmp >> 8);
                *data_ptr++ = (UCHAR)tmp;
                (void)memset(data_ptr, 0, attribute_list_length - 2U);
                *length_ptr = (UINT)(attribute_list_length + 4);     // 4 = attribute_type + attribute_length_attribute_list_length
                break;

            case NX_MSRP_TALKER_DOMAIN_VECTOR:

                *data_ptr++ = NX_MSRP_TALKER_DOMAIN_VECTOR;
                *data_ptr++ = NX_MSRP_DOMAIN_ATTRIBUTE_LENGTH;
                *data_ptr++ = 0;
                attribute_list_length = NX_MSRP_DOMAIN_ATTRIBUTE_LENGTH + 4;
                *data_ptr++ = (UCHAR)attribute_list_length;
                tmp = (USHORT)(lva_event << 13 | num_of_value);
                *data_ptr++ = (UCHAR)(tmp >> 8);
                *data_ptr++ = (UCHAR)tmp;
                (void)memset(data_ptr, 0, attribute_list_length - 2U);
                *length_ptr = (UINT)(attribute_list_length + 4);     // 4 = attribute_type + attribute_length_attribute_list_length

                break;
            case NX_MSRP_TALKER_FAILED_VECTOR:
            default:
                return(NX_MSRP_ATTRIBUTE_TYPE_ERROR);
            }

            return(NX_MSRP_SUCCESS);
        }
    }

    /* Fill packet content next.*/
    if (num_of_value % 3)
    {
        num_of_threepacked = (UINT)(num_of_value / 3 + 1);

        num_of_fourpacked = (UINT)(num_of_value / 3 + 1);
    }
    else
    {

        num_of_threepacked = (UINT)(num_of_value / 3);

        num_of_fourpacked = (UINT)(num_of_value / 4);
    }

    /*ThreePackedEvents BYTE ::= (((((AttributeEvent) *6) + AttributeEvent) *6) + AttributeEvent)*/
    for (i = 0; i < num_of_threepacked; i++)
    {

        threepacked_value[i++] = (UCHAR)(((((threepacked_event[index]) * 6) + threepacked_event[index + 1]) * 6) + threepacked_event[index + 2]);

        index += 3;
    }

    switch (attribute -> attribute_type)
    {

    case NX_MSRP_TALKER_ADVERTISE_VECTOR:

        *data_ptr++ = NX_MSRP_TALKER_ADVERTISE_VECTOR;
        *data_ptr++ = NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH;
        *data_ptr++ = 0;

        /* 4 = vectorhead + endmark*/
        attribute_list_length = (USHORT)(NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH + 4 + num_of_threepacked);
        *data_ptr++ = (UCHAR)attribute_list_length;
        tmp = (USHORT)(lva_event << 13 | num_of_value);
        *data_ptr++ = (UCHAR)(tmp >> 8);
        *data_ptr++ = (UCHAR)tmp;

        nx_msrp_talker_advertise_encode(&((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.talker_advertise, data_ptr);

        for (i = 0; i < num_of_threepacked; i++)
        {
            data_ptr[NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH + i] = threepacked_value[i];
        }

        /* Endmark*/
        data_ptr[NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH + num_of_threepacked] = 0U;
        data_ptr[NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH + num_of_threepacked + 1U] = 0U;

        *length_ptr = (UINT)(attribute_list_length + 4);

        break;

    case NX_MSRP_TALKER_LISTENER_VECTOR:

        index = 0;

        /* FourPackedEvents BYTE ::= ((FourPackedType *64) + (FourPackedType *16)+ (FourPackedType *4) + FourPackedType)*/
        for (i = 0; i < num_of_fourpacked; i++)
        {

            fourpacked_value[i++] = (UCHAR)((fourpacked_event[index] * 64) + (fourpacked_event[index + 1] * 16) +
                                            (fourpacked_event[index + 2] * 4) + fourpacked_event[index + 3]);

            index += 4;
        }
        *data_ptr++ = NX_MSRP_TALKER_LISTENER_VECTOR;
        *data_ptr++ = NX_MSRP_LISTENER_ATTRIBUTE_LENGTH;
        *data_ptr++ = 0;
        attribute_list_length = (USHORT)(NX_MSRP_LISTENER_ATTRIBUTE_LENGTH + 4 + num_of_threepacked + num_of_fourpacked);
        *data_ptr++ = (UCHAR)attribute_list_length;
        tmp = (USHORT)(lva_event << 13 | num_of_value);
        *data_ptr++ = (UCHAR)(tmp >> 8);
        *data_ptr++ = (UCHAR)tmp;

        memcpy(data_ptr, ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.stream_id,
               STREAM_ID_SIZE); /* use case of memcpy is verified. */

        for (i = 0; i < num_of_threepacked; i++)
        {
            *(data_ptr + STREAM_ID_SIZE + i) = threepacked_value[i];
        }

        for (i = 0; i < num_of_fourpacked; i++)
        {
            *(data_ptr + STREAM_ID_SIZE + num_of_threepacked  + i) = fourpacked_value[i];
        }

        /* Endmark*/
        (*(data_ptr + STREAM_ID_SIZE + num_of_threepacked + num_of_fourpacked)) = 0;

        (*(data_ptr + STREAM_ID_SIZE + num_of_threepacked + num_of_fourpacked + 1)) = 0;

        /* 4 = attribute_type + attribute_length_attribute_list_length*/
        *length_ptr = (UINT)(attribute_list_length + 4);

        break;

    case NX_MSRP_TALKER_DOMAIN_VECTOR:

        *data_ptr++ = NX_MSRP_TALKER_DOMAIN_VECTOR;
        *data_ptr++ = NX_MSRP_DOMAIN_ATTRIBUTE_LENGTH;
        *data_ptr++ = 0;
        attribute_list_length = (USHORT)(NX_MSRP_DOMAIN_ATTRIBUTE_LENGTH + 4 + num_of_threepacked);
        *data_ptr++ = (UCHAR)attribute_list_length;
        tmp = (USHORT)((lva_event) << 13 | num_of_value);
        *data_ptr++ = (UCHAR)(tmp >> 8);
        *data_ptr++ = (UCHAR)tmp;

        *data_ptr = ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain.sr_class_id;
        *(data_ptr + 1) = ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain.sr_class_priority;
        *(data_ptr + 2) = (UCHAR)(((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain.sr_class_vid >> 8);
        *(data_ptr + 3) = (UCHAR)(((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.domain.sr_class_vid);

        for (i = 0; i < num_of_threepacked; i++)
        {
            *(data_ptr + sizeof(NX_MSRP_DOMAIN) + i) = threepacked_value[i];
        }

        /* Endmark*/
        (*(data_ptr + sizeof(NX_MSRP_DOMAIN) + num_of_threepacked)) = 0;
        (*(data_ptr + sizeof(NX_MSRP_DOMAIN) + num_of_threepacked + 1)) = 0;

        /* 4 = attribute_type + attribute_length_attribute_list_length*/
        *length_ptr = (UINT)(attribute_list_length + 4);

        break;

    case NX_MSRP_TALKER_FAILED_VECTOR:
    default:

        return(NX_MSRP_ATTRIBUTE_TYPE_ERROR);
        break;
    }

    return(NX_MSRP_SUCCESS);
}

/**************************************************************************/
/*                                                                        */
/*  FUNCTION                                               RELEASE        */
/*                                                                        */
/*    nx_msrp_mrpdu_pack                                  PORTABLE C      */
/*                                                           6.4.3        */
/*  AUTHOR                                                                */
/*                                                                        */
/*    Wen Wang,  Microsoft Corporation                                    */
/*                                                                        */
/*  DESCRIPTION                                                           */
/*                                                                        */
/*    This function pack MRP data unit.                                   */
/*                                                                        */
/*  INPUT                                                                 */
/*                                                                        */
/*    mrp                                   MRP instance pointer          */
/*    participant                           MRP participant               */
/*    packet_ptr                            Packet pointer                */
/*                                                                        */
/*  OUTPUT                                                                */
/*                                                                        */
/*    status                                Completion status             */
/*                                                                        */
/*  CALLS                                                                 */
/*                                                                        */
/*    nx_packet_data_append                 Append data into packet       */
/*    nx_msrp_mrpdu_pack_attribute          Pack MSRP attribute           */
/*    nx_mrp_attribute_event_get            Get MRP attribute mrp_event   */
/*                                                                        */
/*                                                                        */
/*  CALLED BY                                                             */
/*                                                                        */
/*    nx_mrp_join_timeout_process           MRP join timer timeout process*/
/*                                                                        */
/**************************************************************************/
UINT nx_msrp_mrpdu_pack(NX_MRP *mrp, NX_MRP_PARTICIPANT *participant, NX_PACKET *packet_ptr)
{

/* Room for the version byte and the largest single-value message. */
UCHAR             message[1U + 4U + NX_MSRP_TALKER_ADVERTISE_ATTRIBUTE_LENGTH + 5U];
UCHAR             threepacked_event[3] = {0U};
UCHAR             fourpacked_event[4] = {0U};
UINT              prefix_length = 1U;
UINT              message_length;
UINT              status;
USHORT            num_of_values;
NX_MRP_ATTRIBUTE *attribute;

    message[0] = NX_MRP_MSRP_PROTOCOL_VERSION;

    /* Give each declaration its own FirstValue so it retains all its fields. */
    for (attribute = participant -> inused_head; attribute != NX_NULL; attribute = attribute -> next)
    {
        if ((attribute -> applicant.action == NX_MRP_ACTION_NULL) ||
            (attribute -> applicant.action > NX_MRP_ACTION_S_OPT))
        {
            if (participant -> leaveall.action != NX_MRP_ACTION_SLA)
            {
                continue;
            }
            num_of_values = 0U;
        }
        else
        {
            num_of_values = 1U;
            status = nx_mrp_attribute_event_get(attribute, &threepacked_event[0]);
            if (status != NX_SUCCESS)
            {
                return(status);
            }
            if (attribute -> attribute_type == NX_MSRP_TALKER_LISTENER_VECTOR)
            {
                fourpacked_event[0] = ((NX_MSRP_ATTRIBUTE *)attribute) -> msrp_attribute_union.listener.fourpacked_event;
            }
        }

        status = nx_msrp_mrpdu_pack_attribute(participant, attribute, num_of_values, threepacked_event,
                                             fourpacked_event, &message[prefix_length], &message_length);
        if (status != NX_MSRP_SUCCESS)
        {
            return(status);
        }

        status = nx_packet_data_append(packet_ptr, message, prefix_length + message_length, mrp -> pkt_pool, NX_NO_WAIT);
        if (status != NX_SUCCESS)
        {
            return(status);
        }
        prefix_length = 0U;
    }

    if (prefix_length != 0U)
    {
        return(NX_MSRP_WAIT);
    }

    message[0] = 0U;
    message[1] = 0U;
    return(nx_packet_data_append(packet_ptr, message, 2U, mrp -> pkt_pool, NX_NO_WAIT));
}


#endif /* NX_ENABLE_VLAN */

