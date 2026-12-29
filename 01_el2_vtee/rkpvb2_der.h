#ifndef RKPVB2_DER_H
#define RKPVB2_DER_H

/* Pure C zero-delta ASN.1/CBOR rewriter for RKP ProvisioningInfo (OID .30).
 * No libc/kernel headers required: caller provides u8/size_t/memcmp/memcpy/memmove. */

#define RKPVB2_SIG_MAX 128

struct rkpvb2_der_res {
	int edited;          /* 1 if rewritten (0-byte delta), 0 otherwise */
	int sig_len;         /* extracted DER ECDSA signature length (from BIT STRING) */
	unsigned char sig[RKPVB2_SIG_MAX];
};

static int asn1_tlv(const unsigned char *buf, int len, int off,
                    unsigned char *tag, int *voff, int *vlen, int *next)
{
	int p, l, n, i;
	if (off < 0 || off + 2 > len)
		return -1;
	*tag = buf[off];
	p = off + 1;
	l = buf[p++];
	if (l & 0x80) {
		n = l & 0x7f;
		if (n == 0 || n > 3 || p + n > len)
			return -1;
		l = 0;
		for (i = 0; i < n; i++)
			l = (l << 8) | buf[p++];
	}
	if (l < 0 || p + l > len)
		return -1;
	*voff = p;
	*vlen = l;
	*next = p + l;
	return 0;
}

static int cbor_skip(const unsigned char *b, int len, int off, int depth)
{
	unsigned char hdr;
	int mt, ai, p;
	unsigned long long val, i;
	if (depth > 16 || off < 0 || off >= len)
		return -1;
	hdr = b[off++];
	mt = hdr >> 5;
	ai = hdr & 0x1f;
	if (ai < 24) {
		val = ai;
	} else if (ai == 24) {
		if (off + 1 > len) return -1;
		val = b[off++];
	} else if (ai == 25) {
		if (off + 2 > len) return -1;
		val = ((unsigned long long)b[off] << 8) | b[off + 1];
		off += 2;
	} else if (ai == 26) {
		if (off + 4 > len) return -1;
		val = ((unsigned long long)b[off] << 24) |
		      ((unsigned long long)b[off + 1] << 16) |
		      ((unsigned long long)b[off + 2] << 8) | b[off + 3];
		off += 4;
	} else if (ai == 27) {
		if (off + 8 > len) return -1;
		val = 0;
		for (i = 0; i < 8; i++)
			val = (val << 8) | b[off++];
	} else {
		return -1; /* indefinite or unsupported */
	}
	p = off;
	if (mt == 0 || mt == 1 || mt == 7)
		return p;
	if (mt == 2 || mt == 3) {
		if (val > (unsigned long long)(len - p)) return -1;
		return p + (int)val;
	}
	if (mt == 4) {
		for (i = 0; i < val; i++) {
			p = cbor_skip(b, len, p, depth + 1);
			if (p < 0) return -1;
		}
		return p;
	}
	if (mt == 5) {
		for (i = 0; i < val; i++) {
			p = cbor_skip(b, len, p, depth + 1);
			if (p < 0) return -1;
			p = cbor_skip(b, len, p, depth + 1);
			if (p < 0) return -1;
		}
		return p;
	}
	if (mt == 6)
		return cbor_skip(b, len, p, depth + 1);
	return -1;
}

/* Rewrite ProvisioningInfo CBOR in-place with EXACT 0-byte length delta.
 * - If NOT_APPROVED (0x6c "NOT_APPROVED") is present -> 0x7a 00 00 00 08 "APPROVED" (same 13 bytes)
 * - If orange/yellow (0x66 "orange"/"yellow") is present:
 *     * If key 1 is 1-byte uint (0x01 0x18 xx) AND we didn't touch NOT_APPROVED:
 *         canonical 0-byte swap: bump key 1 to 2-byte uint (0x01 0x19 0x01 0x00, +1 byte),
 *         shift bytes between key 1 and key 8 right by 1, write canonical 0x65 "green" (-1 byte).
 *     * Otherwise: write 0x78 0x05 "green" (same 7 bytes, valid RFC 8949 CBOR).
 * Returns 1 if any edit was made, 0 otherwise. */
static int rkpvb2_patch_cbor_zerodelta(unsigned char *c, int len)
{
	int pairs, i, p;
	int key1_val_off = -1;
	int key8_val_off = -1, key8_val_end = -1;
	int na_off = -1; /* offset of 0x6c "NOT_APPROVED" inside key 5 */
	int edited = 0;

	if (len < 4 || (c[0] >> 5) != 5)
		return 0;
	pairs = c[0] & 0x1f;
	if (pairs >= 24)
		return 0;
	p = 1;
	for (i = 0; i < pairs && p < len; i++) {
		int k_off = p, v_off, v_end;
		int k_num = -1;
		if (c[p] < 24) {
			k_num = c[p];
			v_off = p + 1;
		} else {
			v_off = cbor_skip(c, len, p, 0);
			if (v_off < 0) return 0;
		}
		v_end = cbor_skip(c, len, v_off, 0);
		if (v_end < 0) return 0;

		if (k_num == 1 && (v_end - v_off) == 2 && c[v_off] == 0x18) {
			key1_val_off = v_off;
		} else if (k_num == 5 && (v_end - v_off) >= 14) {
			/* Look for 0x6c "NOT_APPROVED" (13 bytes) inside key 5 */
			static const unsigned char na_pat[13] = {
				0x6c, 'N','O','T','_','A','P','P','R','O','V','E','D'
			};
			int j;
			for (j = v_off; j + 13 <= v_end; j++) {
				if (memcmp(c + j, na_pat, 13) == 0) {
					na_off = j;
					break;
				}
			}
		} else if (k_num == 8 && (v_end - v_off) == 7 && c[v_off] == 0x66) {
			if (memcmp(c + v_off + 1, "orange", 6) == 0 ||
			    memcmp(c + v_off + 1, "yellow", 6) == 0) {
				key8_val_off = v_off;
				key8_val_end = v_end;
			}
		}
		(void)k_off;
		p = v_end;
	}
	if (p != len)
		return 0;

	if (na_off >= 0) {
		/* 0x7a 00 00 00 08 "APPROVED" = exact 13 bytes */
		static const unsigned char ap_repl[13] = {
			0x7a, 0x00, 0x00, 0x00, 0x08,
			'A','P','P','R','O','V','E','D'
		};
		memcpy(c + na_off, ap_repl, 13);
		edited = 1;
	}

	if (key8_val_off >= 0) {
		if (na_off < 0 && key1_val_off >= 0 && key1_val_off + 2 < key8_val_off) {
			/* 100% canonical 0-byte swap: key 1 (2B -> 3B) + key 8 (7B -> 6B) */
			int mid_start = key1_val_off + 2;
			int mid_len = key8_val_off - mid_start;
			memmove(c + mid_start + 1, c + mid_start, mid_len);
			c[key1_val_off]     = 0x19;
			c[key1_val_off + 1] = 0x01;
			c[key1_val_off + 2] = 0x00; /* 256 */
			c[key8_val_off + 1] = 0x65;
			memcpy(c + key8_val_off + 2, "green", 5);
			edited = 1;
		} else {
			/* RFC 8949 1-byte length prefix: 0x78 0x05 "green" = exact 7 bytes */
			static const unsigned char gr_repl[7] = {
				0x78, 0x05, 'g','r','e','e','n'
			};
			memcpy(c + key8_val_off, gr_repl, 7);
			edited = 1;
		}
	}
	(void)key8_val_end;
	return edited;
}

static int rkpvb2_process_cert_der(unsigned char *der, int len,
                                   struct rkpvb2_der_res *out)
{
	static const unsigned char oid30[12] = {
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x1e
	};
	unsigned char tag;
	int cert_voff, cert_vlen, cert_end;
	int tbs_voff, tbs_vlen, tbs_end;
	int alg_voff, alg_vlen, alg_end;
	int sig_voff, sig_vlen, sig_end;
	int i, oid_pos = -1;
	int ext_voff, ext_vlen, ext_next;

	out->edited = 0;
	out->sig_len = 0;

	if (len < 128 || len > 2048 || der[0] != 0x30)
		return 0;
	if (asn1_tlv(der, len, 0, &tag, &cert_voff, &cert_vlen, &cert_end) != 0)
		return 0;
	if (tag != 0x30)
		return 0;
	/* Child 1: TBSCertificate */
	if (asn1_tlv(der, cert_end, cert_voff, &tag, &tbs_voff, &tbs_vlen, &tbs_end) != 0 || tag != 0x30)
		return 0;
	/* Quick scan for OID .30 inside TBSCertificate */
	for (i = tbs_voff; i + 12 <= tbs_end; i++) {
		if (memcmp(der + i, oid30, 12) == 0) {
			oid_pos = i;
			break;
		}
	}
	if (oid_pos < 0)
		return 0;

	/* Child 2: signatureAlgorithm */
	if (asn1_tlv(der, cert_end, tbs_end, &tag, &alg_voff, &alg_vlen, &alg_end) != 0 || tag != 0x30)
		return 0;
	/* Child 3: signatureValue (BIT STRING, leading 0x00 unused-bits byte) */
	if (asn1_tlv(der, cert_end, alg_end, &tag, &sig_voff, &sig_vlen, &sig_end) != 0 || tag != 0x03)
		return 0;
	if (sig_vlen < 49 || sig_vlen - 1 > RKPVB2_SIG_MAX || der[sig_voff] != 0x00)
		return 0;

	/* Locate extnValue OCTET STRING immediately after OID .30 (optional critical BOOL) */
	if (asn1_tlv(der, tbs_end, oid_pos + 12, &tag, &ext_voff, &ext_vlen, &ext_next) != 0)
		return 0;
	if (tag == 0x01) {
		if (asn1_tlv(der, tbs_end, ext_next, &tag, &ext_voff, &ext_vlen, &ext_next) != 0)
			return 0;
	}
	if (tag != 0x04 || ext_vlen < 4)
		return 0;

	if (!rkpvb2_patch_cbor_zerodelta(der + ext_voff, ext_vlen))
		return 0;

	out->sig_len = sig_vlen - 1;
	memcpy(out->sig, der + sig_voff + 1, out->sig_len);
	out->edited = 1;
	return 1;
}

/* Parse an ASN.1 TLV with multi-byte tag number support (needed for KeyMint [704]/[719] tags). */
static int asn1_tlv_ex(const unsigned char *buf, int len, int off,
                       int *tag_cls, int *tag_cons, int *tag_num,
                       int *voff, int *vlen, int *next)
{
	unsigned char b0;
	int p, l, n, i, tnum;
	if (off < 0 || off + 2 > len)
		return -1;
	b0 = buf[off];
	*tag_cls = (b0 >> 6) & 0x3;
	*tag_cons = (b0 >> 5) & 0x1;
	tnum = b0 & 0x1f;
	p = off + 1;
	if (tnum == 0x1f) {
		tnum = 0;
		for (i = 0; i < 4; i++) {
			if (p >= len) return -1;
			tnum = (tnum << 7) | (buf[p] & 0x7f);
			if (!(buf[p++] & 0x80))
				break;
			if (i == 3) return -1;
		}
	}
	if (p >= len) return -1;
	l = buf[p++];
	if (l & 0x80) {
		n = l & 0x7f;
		if (n == 0 || n > 3 || p + n > len)
			return -1;
		l = 0;
		for (i = 0; i < n; i++)
			l = (l << 8) | buf[p++];
	}
	if (l < 0 || p + l > len)
		return -1;
	*tag_num = tnum;
	*voff = p;
	*vlen = l;
	*next = p + l;
	return 0;
}

/* Pure C zero-delta in-place rewriter for real hardware StrongBox leaf certificates
 * (Android Key Attestation OID 1.3.6.1.4.1.11129.2.1.17, securityLevel == STRONGBOX(2)).
 * Patches RootOfTrust [704] (32B VBK, 1B deviceLocked=true, 1B state=VERIFIED, 32B VBH)
 * and bootPatchLevel [719] (4B INTEGER) strictly in-place with EXACT 0-byte length delta,
 * then extracts the certificate's DER ECDSA signature for bp_ecdsa matching. */
static int rkpvb2_process_sb_leaf_der(unsigned char *der, int len,
                                      const unsigned char *vbk32,
                                      const unsigned char *vbh32,
                                      unsigned int target_boot_pl,
                                      struct rkpvb2_der_res *out)
{
	static const unsigned char oid17[12] = {
		0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11
	};
	unsigned char tag;
	int cert_voff, cert_vlen, cert_end;
	int tbs_voff, tbs_vlen, tbs_end;
	int alg_voff, alg_vlen, alg_end;
	int sig_voff, sig_vlen, sig_end;
	int i, oid_pos = -1;
	int ext_voff, ext_vlen, ext_next;
	int kd_voff, kd_vlen, kd_end;
	int pos, field_idx, sec_level = -1, km_sec = -1;
	int tee_voff = -1, tee_end = -1;
	int edited = 0;

	out->edited = 0;
	out->sig_len = 0;

	if (len < 128 || len > 2048 || der[0] != 0x30)
		return 0;
	if (asn1_tlv(der, len, 0, &tag, &cert_voff, &cert_vlen, &cert_end) != 0 || tag != 0x30)
		return 0;
	if (asn1_tlv(der, cert_end, cert_voff, &tag, &tbs_voff, &tbs_vlen, &tbs_end) != 0 || tag != 0x30)
		return 0;

	for (i = tbs_voff; i + 12 <= tbs_end; i++) {
		if (memcmp(der + i, oid17, 12) == 0) {
			oid_pos = i;
			break;
		}
	}
	if (oid_pos < 0)
		return 0;

	if (asn1_tlv(der, cert_end, tbs_end, &tag, &alg_voff, &alg_vlen, &alg_end) != 0 || tag != 0x30)
		return 0;
	if (asn1_tlv(der, cert_end, alg_end, &tag, &sig_voff, &sig_vlen, &sig_end) != 0 || tag != 0x03)
		return 0;
	if (sig_vlen < 49 || sig_vlen - 1 > RKPVB2_SIG_MAX || der[sig_voff] != 0x00)
		return 0;

	/* Extension value OCTET STRING (optional critical BOOLEAN first) */
	if (asn1_tlv(der, tbs_end, oid_pos + 12, &tag, &ext_voff, &ext_vlen, &ext_next) != 0)
		return 0;
	if (tag == 0x01) {
		if (asn1_tlv(der, tbs_end, ext_next, &tag, &ext_voff, &ext_vlen, &ext_next) != 0)
			return 0;
	}
	if (tag != 0x04 || ext_vlen < 16)
		return 0;

	/* KeyDescription SEQUENCE */
	if (asn1_tlv(der, ext_voff + ext_vlen, ext_voff, &tag, &kd_voff, &kd_vlen, &kd_end) != 0 || tag != 0x30)
		return 0;

	/* Walk 8 fields: 0:attestVer, 1:attestSec, 2:kmVer, 3:kmSec, 4:challenge, 5:uniqueId, 6:swEnf, 7:teeEnf */
	pos = kd_voff;
	for (field_idx = 0; field_idx < 8 && pos < kd_end; field_idx++) {
		int fvoff, fvlen, fnext;
		if (asn1_tlv(der, kd_end, pos, &tag, &fvoff, &fvlen, &fnext) != 0)
			return 0;
		if (field_idx == 1 && tag == 0x0a && fvlen == 1)
			sec_level = der[fvoff];
		else if (field_idx == 3 && tag == 0x0a && fvlen == 1)
			km_sec = der[fvoff];
		else if (field_idx == 7 && tag == 0x30) {
			tee_voff = fvoff;
			tee_end = fnext;
		}
		pos = fnext;
	}
	/* Strictly StrongBox (SecurityLevel::STRONGBOX == 2) */
	if ((sec_level != 2 && km_sec != 2) || tee_voff < 0)
		return 0;

	/* Walk teeEnforced AuthorizationList tags */
	pos = tee_voff;
	while (pos < tee_end) {
		int tcls, tcons, tnum, evoff, evlen, enext;
		if (asn1_tlv_ex(der, tee_end, pos, &tcls, &tcons, &tnum, &evoff, &evlen, &enext) != 0)
			return 0;
		if (tcls == 2 && tnum == 704) {
			/* [704] EXPLICIT RootOfTrust SEQUENCE */
			int r_voff, r_vlen, r_end;
			if (asn1_tlv(der, enext, evoff, &tag, &r_voff, &r_vlen, &r_end) == 0 && tag == 0x30) {
				int p1, l1, n1, p2, l2, n2, p3, l3, n3, p4, l4, n4;
				unsigned char t1, t2, t3, t4;
				if (asn1_tlv(der, r_end, r_voff, &t1, &p1, &l1, &n1) == 0 && t1 == 0x04 &&
				    asn1_tlv(der, r_end, n1,     &t2, &p2, &l2, &n2) == 0 && t2 == 0x01 && l2 == 1 &&
				    asn1_tlv(der, r_end, n2,     &t3, &p3, &l3, &n3) == 0 && t3 == 0x0a && l3 == 1) {
					if (vbk32 && l1 == 32 && memcmp(der + p1, vbk32, 32) != 0) {
						memcpy(der + p1, vbk32, 32);
						edited = 1;
					}
					if (der[p2] != 0xff) {
						der[p2] = 0xff; /* deviceLocked = true */
						edited = 1;
					}
					if (der[p3] != 0x00) {
						der[p3] = 0x00; /* verifiedBootState = VERIFIED */
						edited = 1;
					}
					if (n3 < r_end &&
					    asn1_tlv(der, r_end, n3, &t4, &p4, &l4, &n4) == 0 && t4 == 0x04) {
						if (vbh32 && l4 == 32 && memcmp(der + p4, vbh32, 32) != 0) {
							memcpy(der + p4, vbh32, 32);
							edited = 1;
						}
					}
				}
			}
		} else if (tcls == 2 && tnum == 719 && target_boot_pl >= 0x01000000U && target_boot_pl < 0x80000000U) {
			/* [719] EXPLICIT bootPatchLevel INTEGER (4-byte exact zero-delta) */
			int ivoff, ivlen, inext;
			if (asn1_tlv(der, enext, evoff, &tag, &ivoff, &ivlen, &inext) == 0 &&
			    tag == 0x02 && ivlen == 4) {
				unsigned char want[4];
				want[0] = (unsigned char)((target_boot_pl >> 24) & 0xff);
				want[1] = (unsigned char)((target_boot_pl >> 16) & 0xff);
				want[2] = (unsigned char)((target_boot_pl >> 8)  & 0xff);
				want[3] = (unsigned char)(target_boot_pl & 0xff);
				if (memcmp(der + ivoff, want, 4) != 0) {
					memcpy(der + ivoff, want, 4);
					edited = 1;
				}
			}
		}
		pos = enext;
	}

	if (!edited)
		return 0;

	out->sig_len = sig_vlen - 1;
	memcpy(out->sig, der + sig_voff + 1, out->sig_len);
	out->edited = 1;
	return 1;
}

#endif
