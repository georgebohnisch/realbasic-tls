/* SPDX-License-Identifier: MPL-2.0
 * Mozilla NSS CA certificate data via the cURL dated PEM archive.
 * Reproducible output; do not edit generated arrays or slot count.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://www.mozilla.org/MPL/2.0/.
 */

#ifndef OSTLS_B3_ANCHORS_H
#define OSTLS_B3_ANCHORS_H
#include <stddef.h>
#include "bearssl_x509.h"
/* C arrays and runtime slots are generated together from one pinned PEM. */
#define OSTLS_B3_NUM_ANCHORS 118
void OSTLS_B3_GetAnchors(const br_x509_trust_anchor **anchors, size_t *count);
#endif
