#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdint.h>
#include <ctype.h>

static int b64_val(int c) {
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

static int b64_decode(const char *s, size_t slen, uint8_t *out, size_t maxout) {
	size_t i = 0, o = 0;
	int buf = 0, bits = 0;
	for (i = 0; i < slen; i++) {
		int v = b64_val((unsigned char)s[i]);
		if (v < 0) continue;
		buf = (buf << 6) | v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (o >= maxout) return -1;
			out[o++] = (uint8_t)((buf >> bits) & 0xff);
		}
	}
	return (int)o;
}

static int tlv(const uint8_t *b, int len, int off, uint8_t *tag, int *vo, int *vl, int *nxt) {
	if (off < 0 || off + 2 > len) return -1;
	*tag = b[off];
	int p = off + 1, l = b[p++];
	if (l & 0x80) {
		int n = l & 0x7f;
		if (n == 0 || n > 3 || p + n > len) return -1;
		l = 0;
		for (int i = 0; i < n; i++) l = (l << 8) | b[p++];
	}
	if (l < 0 || p + l > len) return -1;
	*vo = p; *vl = l; *nxt = p + l;
	return 0;
}

static int cbor_read_uint(const uint8_t *b, int len, int off, int *mt, uint64_t *val, int *nxt) {
	if (off < 0 || off >= len) return -1;
	uint8_t h = b[off++];
	*mt = h >> 5;
	int ai = h & 0x1f;
	if (ai < 24) { *val = (uint64_t)ai; }
	else if (ai == 24) { if (off + 1 > len) return -1; *val = b[off++]; }
	else if (ai == 25) { if (off + 2 > len) return -1; *val = ((uint64_t)b[off]<<8)|b[off+1]; off += 2; }
	else if (ai == 26) { if (off + 4 > len) return -1; *val = ((uint64_t)b[off]<<24)|((uint64_t)b[off+1]<<16)|((uint64_t)b[off+2]<<8)|b[off+3]; off += 4; }
	else if (ai == 27) { if (off + 8 > len) return -1; uint64_t v = 0; for (int i=0;i<8;i++) v = (v<<8)|b[off++]; *val = v; }
	else return -1;
	*nxt = off;
	return 0;
}

static int cbor_skip(const uint8_t *b, int len, int off, int depth) {
	int mt, p; uint64_t val, i;
	if (depth > 16 || cbor_read_uint(b, len, off, &mt, &val, &p) != 0) return -1;
	if (mt == 0 || mt == 1 || mt == 7) return p;
	if (mt == 2 || mt == 3) return (val <= (uint64_t)(len - p)) ? p + (int)val : -1;
	if (mt == 4) { for (i=0; i<val; i++) { p = cbor_skip(b, len, p, depth+1); if (p<0) return -1; } return p; }
	if (mt == 5) { for (i=0; i<val; i++) { p = cbor_skip(b, len, p, depth+1); if (p<0) return -1; p = cbor_skip(b, len, p, depth+1); if (p<0) return -1; } return p; }
	if (mt == 6) return cbor_skip(b, len, p, depth+1);
	return -1;
}

static void json_str(const char *s) {
	putchar('"');
	for (; s && *s; s++) {
		unsigned char c = (unsigned char)*s;
		if (c == '"' || c == '\\') { putchar('\\'); putchar(c); }
		else if (c >= 0x20 && c < 0x7f) putchar(c);
	}
	putchar('"');
}

int main(int argc, char **argv) {
	if (argc < 2) { fprintf(stderr, "Usage: vtee_kbinfo <keybox.xml>\n"); return 1; }
	FILE *f = fopen(argv[1], "rb");
	if (!f) { printf("{\"ok\":false,\"error\":\"cannot open\"}\n"); return 1; }
	fseek(f, 0, SEEK_END);
	long fsz = ftell(f);
	if (fsz <= 0 || fsz > 262144) { fclose(f); printf("{\"ok\":false,\"error\":\"bad size\"}\n"); return 1; }
	fseek(f, 0, SEEK_SET);
	char *txt = malloc((size_t)fsz + 1);
	if (!txt) { fclose(f); return 1; }
	fread(txt, 1, (size_t)fsz, f);
	txt[fsz] = 0;
	fclose(f);

	const char *beg_tag = "-----BEGIN CERTIFICATE-----";
	const char *end_tag = "-----END CERTIFICATE-----";
	int cert_cnt = 0;
	uint8_t first_der[4096];
	int first_len = 0;
	const char *p = txt;
	while ((p = strstr(p, beg_tag)) != NULL) {
		p += strlen(beg_tag);
		const char *e = strstr(p, end_tag);
		if (!e) break;
		if (cert_cnt == 0) {
			first_len = b64_decode(p, (size_t)(e - p), first_der, sizeof(first_der));
		}
		cert_cnt++;
		p = e + strlen(end_tag);
	}
	free(txt);

	if (cert_cnt == 0 || first_len < 64) {
		printf("{\"ok\":false,\"certs\":0,\"error\":\"no certs\"}\n");
		return 1;
	}

	char serial[128] = "", nb[32] = "", na[32] = "";
	char mfr[64] = "", approval[32] = "", vb_state[32] = "", level[16] = "";
	uint64_t certs_issued = 0, build_date = 0;
	int has_oid30 = 0;

	uint8_t tag;
	int cvo, cvl, cnxt, tvo, tvl, tnxt;
	if (tlv(first_der, first_len, 0, &tag, &cvo, &cvl, &cnxt) == 0 && tag == 0x30 &&
	    tlv(first_der, cnxt, cvo, &tag, &tvo, &tvl, &tnxt) == 0 && tag == 0x30) {
		int off = tvo, vo, vl, nx;
		if (tlv(first_der, tnxt, off, &tag, &vo, &vl, &nx) == 0 && tag == 0xa0)
			off = nx;
		if (tlv(first_der, tnxt, off, &tag, &vo, &vl, &nx) == 0 && tag == 0x02) {
			int k = 0;
			for (int i = 0; i < vl && k < 120; i++) {
				if (k == 0 && first_der[vo + i] == 0 && i + 1 < vl) continue;
				k += snprintf(serial + k, sizeof(serial) - k, "%02x", first_der[vo + i]);
			}
			off = nx;
		}
		/* skip sigAlg & issuer */
		if (tlv(first_der, tnxt, off, &tag, &vo, &vl, &nx) == 0) off = nx;
		if (tlv(first_der, tnxt, off, &tag, &vo, &vl, &nx) == 0) off = nx;
		/* validity */
		if (tlv(first_der, tnxt, off, &tag, &vo, &vl, &nx) == 0 && tag == 0x30) {
			int v1o, v1l, v1n, v2o, v2l, v2n;
			if (tlv(first_der, nx, vo, &tag, &v1o, &v1l, &v1n) == 0 && v1l < 30) {
				memcpy(nb, first_der + v1o, (size_t)v1l); nb[v1l] = 0;
				if (tlv(first_der, nx, v1n, &tag, &v2o, &v2l, &v2n) == 0 && v2l < 30) {
					memcpy(na, first_der + v2o, (size_t)v2l); na[v2l] = 0;
				}
			}
			off = nx;
		}
		/* subject: detect batch security level via O (2.5.4.10) or title (2.5.4.12) */
		if (tlv(first_der, tnxt, off, &tag, &vo, &vl, &nx) == 0 && tag == 0x30) {
			static const uint8_t oid_o[5] = {0x06, 0x03, 0x55, 0x04, 0x0a};
			static const uint8_t oid_t[5] = {0x06, 0x03, 0x55, 0x04, 0x0c};
			for (int i = vo; i + 7 <= nx; i++) {
				if (memcmp(first_der + i, oid_o, 5) == 0 || memcmp(first_der + i, oid_t, 5) == 0) {
					int so, sl, sn;
					uint8_t stag;
					if (tlv(first_der, nx, i + 5, &stag, &so, &sl, &sn) == 0 &&
					    (stag == 0x0c || stag == 0x13 || stag == 0x16)) {
						const char *sv = (const char *)(first_der + so);
						if (sl == 3 && strncasecmp(sv, "TEE", 3) == 0) {
							strcpy(level, "TEE");
							break;
						} else if (sl == 9 && strncasecmp(sv, "StrongBox", 9) == 0) {
							strcpy(level, "StrongBox");
							break;
						}
					}
				}
			}
		}
		/* find OID 1.3.6.1.4.1.11129.2.1.30 */
		static const uint8_t oid30[12] = {0x06,0x0a,0x2b,0x06,0x01,0x04,0x01,0xd6,0x79,0x02,0x01,0x1e};
		for (int i = tvo; i + 12 <= tnxt; i++) {
			if (memcmp(first_der + i, oid30, 12) == 0) {
				int eo, el, en;
				if (tlv(first_der, tnxt, i + 12, &tag, &eo, &el, &en) == 0) {
					if (tag == 0x01) tlv(first_der, tnxt, en, &tag, &eo, &el, &en);
					if (tag == 0x04 && el >= 2) {
						has_oid30 = 1;
						const uint8_t *cb = first_der + eo;
						int mt, cp; uint64_t pairs;
						if (cbor_read_uint(cb, el, 0, &mt, &pairs, &cp) == 0 && mt == 5) {
							for (uint64_t m = 0; m < pairs && cp < el; m++) {
								int kmt, vp; uint64_t knum;
								if (cbor_read_uint(cb, el, cp, &kmt, &knum, &vp) != 0) break;
								int vend = cbor_skip(cb, el, vp, 0);
								if (vend < 0) break;
								if (kmt == 0) {
									int vmt, vdata; uint64_t vval;
									if (cbor_read_uint(cb, el, vp, &vmt, &vval, &vdata) == 0) {
										if (knum == 1 && vmt == 0) certs_issued = vval;
										else if (knum == 3 && vmt == 3 && vval < sizeof(mfr)) {
											memcpy(mfr, cb + vdata, (size_t)vval); mfr[vval] = 0;
										} else if (knum == 7 && vmt == 0) build_date = vval;
										else if (knum == 8 && vmt == 3 && vval < sizeof(vb_state)) {
											memcpy(vb_state, cb + vdata, (size_t)vval); vb_state[vval] = 0;
										} else if (knum == 5 && vmt == 5) {
											int sp = vdata;
											for (uint64_t sm = 0; sm < vval && sp < vend; sm++) {
												int skmt, svp; uint64_t sk;
												if (cbor_read_uint(cb, vend, sp, &skmt, &sk, &svp) != 0) break;
												int svend = cbor_skip(cb, vend, svp, 0);
												if (svend < 0) break;
												if (skmt == 0 && sk == 1) {
													int svmt, svd; uint64_t svl;
													if (cbor_read_uint(cb, vend, svp, &svmt, &svl, &svd) == 0 &&
													    svmt == 3 && svl < sizeof(approval)) {
														memcpy(approval, cb + svd, (size_t)svl); approval[svl] = 0;
													}
												}
												sp = svend;
											}
										}
									}
								}
								cp = vend;
							}
						}
					}
				}
				break;
			}
		}
	}

	printf("{\"ok\":true,\"certs\":%d,\"serial\":", cert_cnt);
	json_str(serial);
	printf(",\"not_before\":"); json_str(nb);
	printf(",\"not_after\":"); json_str(na);
	printf(",\"rkp\":%s,\"certs_issued\":%llu,\"mfr\":",
	       has_oid30 ? "true" : "false", (unsigned long long)certs_issued);
	json_str(mfr);
	printf(",\"approval\":"); json_str(approval);
	printf(",\"build_date\":%llu,\"vb_state\":", (unsigned long long)build_date);
	json_str(vb_state);
	printf(",\"level\":"); json_str(level);
	printf("}\n");
	return 0;
}
