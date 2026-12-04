#include "curl_setup.h"
#include <curl/curl.h>
#include "impersonate.h"

const struct impersonate_opts impersonations[] = {
{
    .target = "chrome152",
    .alias = "chrome152",
    .ciphers = "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA",
    .httpversion = CURL_HTTP_VERSION_2_0,
    .ssl_version = CURL_SSLVERSION_TLSv1_2 | CURL_SSLVERSION_MAX_DEFAULT,
    /* X25519MLKEM768 (hybrid post-quantum, group 0x11ec) is intentionally
     * omitted. AWS-LC's hybrid ML-KEM key share is rejected by some CDNs
     * (e.g. res.public.onecdn.static.microsoft) with
     * SSLV3_ALERT_ILLEGAL_PARAMETER, which prevents Outlook from booting.
     * The remaining classical groups keep the pinned JA4/Akamai fingerprint
     * unchanged (verified by scripts/check_fingerprint.py). */
    .curves = "X25519:P-256:P-384",
    .http3_curves = "X25519:P-256:P-384",
    .sig_hash_algs = "mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    .cert_compression = "brotli",
    .tls_delegated_credentials = NULL,
    .tls_trust_anchors = "11129.9.11,11129.9.7,52580.200109.1.18,11129.9.10,11129.9.8,44947.2.13,44947.2.14,44947.2.1,52580.200109.1.11,11129.9.15,44947.2.20,11129.9.1,11129.9.4,11129.9.12,44947.2.18,44947.2.15,11129.9.13,52580.200109.1.13,52580.200109.1.10,52580.200109.1.12,52580.200109.1.9,11129.9.6,52580.200109.1.7,11129.9.5,44947.2.6,52580.200109.1.19,44947.2.19,52580.200109.1.8",
    .alpn = true,
    .alps = true,
    .ech = "true",
    .http_header_order = "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cache-control,cookie",
    .http3_http_header_order = "sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,priority,cookie",
    .tls_session_ticket = true,
    .tls_permute_extensions = true,
    .tls_grease = true,
    .tls_use_new_alps_codepoint = true,
    .tls_signed_cert_timestamps = true,
    .tls_record_size_limit = 0,
    .tls_key_shares_limit = 2,
    .tls_extension_order = NULL,
    .http2_settings = "1:65536;2:0;4:6291456;6:262144",
    .http2_window_update = 15663105,
    .http2_pseudo_headers_order = "masp",
    .http2_no_priority = false,
    .http3_settings = "1:65536;6:262144;7:100;51:1;GREASE",
    .http3_pseudo_headers_order = "masp",
    .http3_tls_extension_order = "0-16-65037-43-17613-57-45-13-51-10-51764-27",
    .quic_transport_parameters = "12584:0x4f524947;15:AUTO;GREASE;4:15728640;32:65536;5:6291456;9:103;1:30000;6:6291456;7:6291456;17:1@1,GREASE;3:1472;8:100",
    .split_cookies = true,
    .form_boundary = "webkit",
    .http2_stream_weight = 256,
    .http2_stream_exclusive = 1,
    .http_headers = {
      "sec-ch-ua: \"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "upgrade-insecure-requests: 1",
      "user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "sec-fetch-site: none",
      "sec-fetch-mode: navigate",
      "sec-fetch-user: ?1",
      "sec-fetch-dest: document",
      "accept-encoding: gzip, deflate, br, zstd",
      "accept-language: en-US,en;q=0.9",
      "priority: u=0, i",
      "cache-control: max-age=0",
    },
    .http3_headers = {
      "sec-ch-ua: \"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"",
      "sec-ch-ua-mobile: ?0",
      "sec-ch-ua-platform: \"Windows\"",
      "user-agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36",
      "accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
      "sec-fetch-site: none",
      "sec-fetch-mode: cors",
      "sec-fetch-dest: empty",
      "accept-encoding: gzip, deflate, br, zstd",
      "accept-language: en-US,en;q=0.9",
      "priority: u=1, i",
    },
  }
};


const size_t num_impersonations = sizeof(impersonations) / sizeof(impersonations[0]);
