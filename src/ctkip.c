/* RSA CT-KIP provisioning client, adapted from dlenski/rsa_ct_kip.
 *
 * The MIT License
 *
 * Copyright (c) 2018-2019 Daniel Lenski
 * Copyright (c) 2019 Conrad Meyer (ct_kip_prf_aes.py)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>
#include <libxml/parser.h>
#include <openssl/core_names.h>
#include <openssl/param_build.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>

#include "common.h"
#include "securid.h"

static const char pd[] =
	"<?xml version=\"1.0\"?>"
	"<ProvisioningData>"
	"<Version>5.0.2.440"
	"</Version>"
	"<Manufacturer>RSA Security Inc."
	"</Manufacturer>"
	"<FormFactor/>"
	"</ProvisioningData>";

static const char req1_hello[] =
	"<ClientHello"
	" xmlns=\"http://www.rsasecurity.com/rsalabs/otps/schemas/2005/11/ct-kip#\""
	" xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\""
	" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" Version=\"1.0\">"
	"<SupportedKeyTypes"
	" xmlns=\"\">"
	"<Algorithm xsi:type=\"xsd:anyURI\">http://www.rsasecurity.com/rsalabs/otps/schemas/2005/09/otps-wst#SecurID-AES"
	"</Algorithm>"
	"</SupportedKeyTypes>"
	"<SupportedEncryptionAlgorithms"
	" xmlns=\"\">"
	"<Algorithm xsi:type=\"xsd:anyURI\">http://www.w3.org/2001/04/xmlenc#rsa-1_5"
	"</Algorithm>"
	"</SupportedEncryptionAlgorithms>"
	"<SupportedMACAlgorithms"
	" xmlns=\"\">"
	"<Algorithm xsi:type=\"xsd:anyURI\">http://www.rsasecurity.com/rsalabs/otps/schemas/2005/11/ct-kip#ct-kip-prf-aes"
	"</Algorithm>"
	"</SupportedMACAlgorithms>"
	"</ClientHello>";

static const char req2_tmpl[] =
	"<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
	"<ClientNonce"
	" xmlns=\"http://www.rsasecurity.com/rsalabs/otps/schemas/2005/11/ct-kip#\" Version=\"1.0\" SessionID=\"%s\">"
	"<EncryptedNonce"
	" xmlns=\"\">%s"
	"</EncryptedNonce>"
	"<Extensions"
	" xmlns=\"\""
	" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\""
	" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">"
	"<Extension"
	" xmlns=\"\""
	" xmlns:ct-kip=\"http://www.rsasecurity.com/rsalabs/otps/schemas/2005/12/ct-kip#\""
	" xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\""
	" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">"
	"<Data>%s"
	"</Data>"
	"</Extension>"
	"</Extensions>"
	"</ClientNonce>";

/* Bound both the HTTP body and the nested base64-encoded documents. */
#define MAX_REPLY (256 * 1024)
struct reply {
	size_t len;
	char data[MAX_REPLY];
};

static size_t receive(char *data, size_t size, size_t count, void *arg)
{
	struct reply *r = arg;
	size_t n = size * count;

	if (n > sizeof(r->data) - r->len)
		return 0;
	memcpy(r->data + r->len, data, n);
	r->len += n;
	return n;
}

static xmlNode *parse(const char *data, int len, const char *root)
{
	xmlDoc *doc = xmlReadMemory(data, len, NULL, NULL,
		XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
	xmlNode *node = xmlDocGetRootElement(doc);

	if (!node || doc->intSubset || doc->extSubset ||
	    !xmlStrEqual(node->name, BAD_CAST root))
		die("CT-KIP: invalid %s document\n", root);
	return node;
}

static xmlNode *child(xmlNode *parent, const char *name)
{
	xmlNode *n;

	for (n = parent ? parent->children : NULL; n; n = n->next)
		if (n->type == XML_ELEMENT_NODE &&
		    xmlStrEqual(n->name, BAD_CAST name))
			return n;
	return NULL;
}

static int attribute_matches(xmlNode *node, const char *name, const xmlChar *expected)
{
	xmlChar *attr = xmlGetProp(node, BAD_CAST name);
	int match = xmlStrEqual(attr, expected);

	xmlFree(attr);
	return match;
}

static const char *value(xmlNode *parent, const char *name, const char *def)
{
	xmlNode *n = child(parent, name);

	if (!n && def)
		return def;
	if (!n || !n->children || n->children->next ||
	    !xmlNodeIsText(n->children))
		die("CT-KIP: missing or invalid %s\n", name);
	return (char *)n->children->content;
}

static char *encode(const void *data, int len)
{
	char *out = xmalloc(4 * ((len + 2) / 3) + 1);

	EVP_EncodeBlock((unsigned char *)out, data, len);
	return out;
}

static int decode(xmlNode *parent, const char *name, void *out, int limit)
{
	const char *s = value(parent, name, NULL);
	int len = 0, n, end;
	unsigned char *tmp = xmalloc(strlen(s) + 1);

	for (; *s; s++)
		if (!strchr(" \r\n\t", *s))
			tmp[len++] = *s;
	end = len;
	while (end && tmp[end - 1] == '=')
		end--;
	if (!len || len % 4 || len - end > 2 || memchr(tmp, '=', end))
		die("CT-KIP: invalid %s encoding\n", name);
	n = EVP_DecodeBlock(tmp, tmp, len) - (len - end);
	if (n <= 0 || n > limit)
		die("CT-KIP: invalid %s encoding\n", name);
	memcpy(out, tmp, n);
	free(tmp);
	return n;
}

static void check_curl(CURLcode rc)
{
	if (rc != CURLE_OK)
		die("CT-KIP: %s\n", curl_easy_strerror(rc));
}

static xmlNode *exchange(CURL *curl, const char *code, const char *action,
			 const char *request, const char *expected, xmlNode **info)
{
	struct reply *r = xzalloc(sizeof(*r));
	struct curl_slist *headers = NULL;
	char *auth = xconcat("Authorization: ", code);
	char *payload = encode(request, strlen(request));
	char *provision = encode(pd, strlen(pd));
	char *body;
	xmlNode *env, *resp, *result;
	long status;
	char error[CURL_ERROR_SIZE];
	CURLcode rc;
	int len;

	if (asprintf(&body,
		"<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">"
		"<s:Body><ClientRequest xmlns=\"http://ctkipservice.rsasecurity.com\">"
		"<AuthData>%s</AuthData><ProvisioningData>%s</ProvisioningData>"
		"<Request>%s</Request></ClientRequest></s:Body></s:Envelope>",
		code, provision, payload) < 0)
		die("out of memory\n");

	if (!(headers = curl_slist_append(headers, auth)) ||
	    !(headers = curl_slist_append(headers, action)) ||
	    !(headers = curl_slist_append(headers, "Content-Type: application/vnd.otps.ct-kip")))
		die("out of memory\n");
	check_curl(curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers));
	check_curl(curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body));
	check_curl(curl_easy_setopt(curl, CURLOPT_WRITEDATA, r));
	check_curl(curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, error));
	rc = curl_easy_perform(curl);
	if (rc == CURLE_PEER_FAILED_VERIFICATION)
		die("CT-KIP: %s\n", error);
	check_curl(rc);
	check_curl(curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status));
	curl_slist_free_all(headers);
	free(auth);
	free(body);
	free(provision);
	free(payload);
	if (status != 200)
		die("CT-KIP: HTTP status %ld\n", status);

	env = parse(r->data, r->len, "Envelope");
	resp = child(child(env, "Body"), "ServerResponse");
	if (!resp || strcmp(value(resp, "AuthData", NULL), code))
		die("CT-KIP: server rejected request or returned invalid authorization\n");
	len = decode(resp, "ProvisioningData", r->data, MAX_REPLY);
	*info = parse(r->data, len, "ProvisioningData");
	len = decode(resp, "Response", r->data, MAX_REPLY);
	result = parse(r->data, len, expected);
	xmlFreeDoc(env->doc);
	free(r);
	return result;
}

/* RSA advertises rsa-1_5 but uses RSAES-OAEP with SHA-1. */
static char *encrypt_nonce(xmlNode *key, unsigned char *mod, int modlen,
			   const unsigned char *nonce)
{
	unsigned char exp[8], encrypted[1024];
	size_t len = sizeof(encrypted);
	int explen = decode(key, "Exponent", exp, sizeof(exp));
	BIGNUM *n = BN_bin2bn(mod, modlen, NULL);
	BIGNUM *e = BN_bin2bn(exp, explen, NULL);
	OSSL_PARAM_BLD *builder = OSSL_PARAM_BLD_new();
	OSSL_PARAM *params = NULL;
	EVP_PKEY *pub = NULL;
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);

	if (!n || !e || !builder || !ctx || BN_num_bits(n) < 1024 ||
	    !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n) ||
	    !OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e) ||
	    !(params = OSSL_PARAM_BLD_to_param(builder)) ||
	    EVP_PKEY_fromdata_init(ctx) <= 0 ||
	    EVP_PKEY_fromdata(ctx, &pub, EVP_PKEY_PUBLIC_KEY, params) <= 0)
		die("CT-KIP: invalid RSA key\n");
	EVP_PKEY_CTX_free(ctx);
	OSSL_PARAM_free(params);
	OSSL_PARAM_BLD_free(builder);
	BN_free(n);
	BN_free(e);

	ctx = EVP_PKEY_CTX_new(pub, NULL);
	if (!ctx || EVP_PKEY_public_check(ctx) <= 0 ||
	    EVP_PKEY_encrypt_init(ctx) <= 0 ||
	    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
	    EVP_PKEY_encrypt(ctx, encrypted, &len, nonce, 16) <= 0)
		die("CT-KIP: nonce encryption failed\n");
	EVP_PKEY_CTX_free(ctx);
	EVP_PKEY_free(pub);
	return encode(encrypted, len);
}

/* Both derivations need one block. RSA appends the big-endian counter. */
static void derive(unsigned char *out, const unsigned char *key,
		   const unsigned char *prefix, size_t len,
		   const char *label, const unsigned char *nonce)
{
	unsigned char *msg = xmalloc(len + strlen(label) + 20);

	if (len)
		memcpy(msg, prefix, len);
	memcpy(msg + len, label, strlen(label));
	len += strlen(label);
	memcpy(msg + len, nonce, 16);
	memcpy(msg + len + 16, "\0\0\0\1", 4);
	if (!EVP_Q_mac(NULL, "CMAC", NULL, "AES-128-CBC", NULL,
		       key, 16, msg, len + 20, out, 16, NULL))
		die("CT-KIP: CMAC failed\n");
	OPENSSL_cleanse(msg, len + 20);
	free(msg);
}

static void token_fields(struct securid_token *t, xmlNode *result, xmlNode *info)
{
	xmlNode *ext = child(child(result, "Extensions"), "Extension");
	xmlNode *interval = child(child(ext, "OTPMode"), "Time");
	xmlChar *seconds = interval ? xmlGetProp(interval, BAD_CAST "TimeInterval") : NULL;
	const char *digits = value(ext, "OTPLength", "8");
	const char *pin = value(info, "AddPIN", "1");
	const char *date = value(result, "KeyExpiryDate", NULL);
	struct tm tm = { 0 };
	int y, m, d;
	time_t expiry;

	t->serial[SERIAL_CHARS] = 0;
	if (decode(result, "KeyID", t->serial, SERIAL_CHARS) != SERIAL_CHARS ||
	    strspn(t->serial, "0123456789") != SERIAL_CHARS)
		die("CT-KIP: invalid serial number\n");
	if (strcmp(value(ext, "OTPFormat", "Decimal"), "Decimal") ||
	    strlen(digits) != 1 || *digits < '1' || *digits > '8' ||
	    (seconds && strcmp((char *)seconds, "60") && strcmp((char *)seconds, "30")) ||
	    (strcmp(pin, "1") && strcmp(pin, "0")))
		die("CT-KIP: unsupported token parameters\n");
	t->version = 2;
	t->flags = FL_128BIT | FL_TIMESEEDS | ((*digits - '1') << FLD_DIGIT_SHIFT);
	if (!seconds || !strcmp((char *)seconds, "60"))
		t->flags |= 1 << FLD_NUMSECONDS_SHIFT;
	if (*pin == '1')
		t->flags |= 2 << FLD_PINMODE_SHIFT;
	xmlFree(seconds);

	if (sscanf(date, "%4d-%2d-%2d", &y, &m, &d) != 3 || y < 2000 || y > 2044)
		die("CT-KIP: invalid expiry date\n");
	tm.tm_year = y - 1900;
	tm.tm_mon = m - 1;
	tm.tm_mday = d;
	expiry = timegm(&tm);
	if (expiry < SECURID_EPOCH || tm.tm_mon != m - 1 || tm.tm_mday != d ||
	    (expiry - SECURID_EPOCH) / 86400 >= (1 << 14))
		die("CT-KIP: unrepresentable expiry date\n");
	t->exp_date = (expiry - SECURID_EPOCH) / 86400;
	t->has_dec_seed = 1;
}

void ctkip_import(struct securid_token *t, const char *url, const char *code)
{
	CURL *curl;
	xmlNode *hello, *info, *key, *result;
	xmlChar *session, *escaped;
	unsigned char mod[1025], client[16], server[16], mac[16], expected[16];
	char *encrypted, *echo, *request;
	const char *ca = getenv("CURL_CA_BUNDLE");
	int len, offset = 0;

	if (!*code || strlen(code) > 256 ||
	    strspn(code, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_.+/=") != strlen(code))
		die("CT-KIP: invalid activation code\n");
	check_curl(curl_global_init(CURL_GLOBAL_DEFAULT));
	curl = curl_easy_init();
	if (!curl)
		die("CT-KIP: cannot initialize HTTPS\n");
	check_curl(curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https"));
	check_curl(curl_easy_setopt(curl, CURLOPT_URL, url));
	check_curl(curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L));
	check_curl(curl_easy_setopt(curl, CURLOPT_USERAGENT, "HTTPPOST"));
	check_curl(curl_easy_setopt(curl, CURLOPT_COOKIEFILE, ""));
	check_curl(curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, receive));
	if (ca && *ca)
		check_curl(curl_easy_setopt(curl, CURLOPT_CAINFO, ca));

	hello = exchange(curl, code, "SOAPAction: StartService", req1_hello,
			 "ServerHello", &info);
	xmlFreeDoc(info->doc);
	session = xmlGetProp(hello, BAD_CAST "SessionID");
	if (!session || !*session ||
	    !attribute_matches(hello, "Status", BAD_CAST "Continue"))
		die("CT-KIP: invalid ServerHello\n");
	key = child(child(child(hello, "EncryptionKey"), "KeyValue"), "RSAKeyValue");
	len = decode(key, "Modulus", mod, sizeof(mod));
	while (offset < len && !mod[offset])
		offset++;
	if (decode(child(hello, "Payload"), "Nonce", server, 16) != 16 ||
	    RAND_bytes(client, 16) != 1)
		die("CT-KIP: nonce error\n");
	encrypted = encrypt_nonce(key, mod + offset, len - offset, client);
	derive(t->dec_seed, client, mod + offset, len - offset, "Key generation", server);
	derive(expected, t->dec_seed, NULL, 0, "MAC 2 Computation", client);
	OPENSSL_cleanse(client, sizeof(client));

	echo = encode(server, 16);
	escaped = xmlEncodeSpecialChars(hello->doc, session);
	if (!escaped || asprintf(&request, req2_tmpl, escaped, encrypted, echo) < 0)
		die("out of memory\n");
	xmlFree(escaped);
	xmlFreeDoc(hello->doc);
	free(echo);
	free(encrypted);
	result = exchange(curl, code, "SOAPAction: ServerFinished", request,
			  "ServerFinished", &info);
	free(request);
	curl_easy_cleanup(curl);
	curl_global_cleanup();

	if (!attribute_matches(result, "SessionID", session) ||
	    !attribute_matches(result, "Status", BAD_CAST "Success"))
		die("CT-KIP: invalid ServerFinished\n");
	xmlFree(session);
	if (decode(result, "Mac", mac, 16) != 16 ||
	    CRYPTO_memcmp(expected, mac, 16))
		die("CT-KIP: MAC verification failed\n");
	token_fields(t, result, info);
	xmlFreeDoc(result->doc);
	xmlFreeDoc(info->doc);
}
