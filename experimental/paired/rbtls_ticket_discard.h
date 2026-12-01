#ifndef RBTLS_TICKET_DISCARD_H
#define RBTLS_TICKET_DISCARD_H

#include <stddef.h>

/* Inspect one already authenticated TLS 1.3 post-handshake plaintext
 * record. A true result means it contains only complete discardable
 * NewSessionTicket messages; it does not authorize resumption. */
int RBTLS_TicketsDiscardable(const unsigned char *plain,size_t size);

#endif
