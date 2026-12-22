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

hash_state * bmx_digest_whirlpool_init() {
	hash_state * state = malloc(sizeof(hash_state));
	whirlpool_init(state);
	return state;
}

int bmx_digest_whirlpool_process(hash_state * state, char * buf, int length) {
	bmx_digest_check_input(buf, length);
	return whirlpool_process(state, (const unsigned char *)buf, length);
}

int bmx_digest_whirlpool_done(hash_state * state, BBArray * out) {
	BBBYTE * p = bmx_digest_output(out, 64);

	int res = whirlpool_done(state, p);
	whirlpool_init(state);
	return res;
}
