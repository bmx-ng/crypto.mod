/*
  Copyright (C) 2019-2022 Bruce A Henderson

  This software is provided 'as-is', without any express or implied
  warranty.  In no event will the authors be held liable for any damages
  arising from the use of this software.

  Permission is granted to anyone to use this software for any purpose,
  including commercial applications, and to alter it and redistribute it
  freely, subject to the following restrictions:

  1. The origin of this software must not be misrepresented; you must not
     claim that you wrote the original software. If you use this software
     in a product, an acknowledgment in the product documentation would be
     appreciated but is not required.
  2. Altered source versions must be plainly marked as such, and must not be
     misrepresented as being the original software.
  3. This notice may not be removed or altered from any source distribution.
*/
#include "tomcrypt.h"
#include "brl.mod/blitz.mod/blitz.h"

void bmx_digest_check_input(const void *data, int length);
BBBYTE *bmx_digest_output(BBArray *out, int length);

crc32_state * bmx_digest_crc32_init() {
	crc32_state * state = malloc(sizeof(crc32_state));
	crc32_init(state);
	return state;
}

void bmx_digest_crc32_update(crc32_state * state, char * buf, int length) {
	bmx_digest_check_input(buf, length);
	crc32_update(state, (const unsigned char *)buf, length);
}

void bmx_digest_crc32_finish(crc32_state * state, BBArray * out, int size) {
	if (size != 4) bbExThrowCString("CRC32 output requires four bytes");
	crc32_finish(state, bmx_digest_output(out, 4), 4);
	crc32_init(state);
}

void bmx_digest_crc32_finish_int(crc32_state * state, int * out) {
	unsigned char bytes[4];
	crc32_finish(state, bytes, 4);
	crc32_init(state);
	BBUINT value = ((BBUINT)bytes[0] << 24) | ((BBUINT)bytes[1] << 16) |
	               ((BBUINT)bytes[2] << 8) | (BBUINT)bytes[3];
	memcpy(out, &value, sizeof(value));
}
