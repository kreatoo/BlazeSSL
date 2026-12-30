#!/usr/bin/env python3
"""Write the function matrix to MATRIX.md and to docs/manual/functions.md.

The table lists every name that OpenSSL 3 or OpenSSL 4 exports from libssl. The chapter in
docs/manual/functions.md shows the same table in the documentation site.
"""

from pathlib import Path
import re

root = Path(__file__).resolve().parent.parent


def read_num(name):
    items = {}
    for l in open(root / "abi" / name, "r").readlines():
        l = l.strip()
        if not l or l[0] == "#":
            continue
        name_, ord, ver, flags = l.split()
        exist, _, type, flags = flags.split(":")
        flags = set(flags.strip().split(","))
        flags.discard("")
        assert type == "FUNCTION"
        if exist == "EXIST":
            items[name_] = flags
    return items


def read_pages():
    pages = {}
    for l in open(root / "abi" / "openssl-manpages.txt", "r").readlines():
        l = l.strip()
        if not l or l[0] == "#":
            continue
        name, page = l.split()
        pages[name] = page
    return pages


num3 = read_num("openssl-3.num")
num4 = read_num("openssl-4.num")
items = {}
for name in sorted(set(num3) | set(num4)):
    items[name] = num3.get(name, set()) | num4.get(name, set())
libs = {}
for name in items:
    libs[name] = ", ".join(
        lib for lib, num in (("3", num3), ("4", num4)) if name in num
    )

pages = read_pages()


def flags(f):
    r = ["[^%s]" % x.lower() for x in sorted(f)]

    return " ".join(r)


def curl_p(name):
    return "✅" if name in CURL else ""


def nginx_p(name):
    return "✅" if name in NGINX else ""


def haproxy_p(name):
    return "✅" if name in HAPROXY else ""


def impl_p(name):
    if impls.get(name):
        return "✅"
    return "⚠️ [^stub]"


def symbol(name):
    if name in pages:
        return "[`%s`](https://docs.openssl.org/master/man3/%s/)" % (name, pages[name])
    return "`%s`" % name


def read_impls():
    pattern = re.compile(
        r"\bentry(_stub)?!\s*\{(?:\s|//[^\n]*|/\*.*?\*/)*pub\s+fn\s+_([A-Za-z0-9_]+)",
        re.S,
    )
    items = {}
    for file in sorted((root / "src").rglob("*.rs")):
        for match in pattern.finditer(file.read_text()):
            items[match.group(2)] = match.group(1) is None
    return items


impls = read_impls()

# Combined requirements of curl 7.81.0-1ubuntu1.15, and curl 8.5.0
# extracted by running with LD_DEBUG=all
CURL = set("""
BIO_f_ssl
OPENSSL_init_ssl
SSL_alert_desc_string_long
SSL_CIPHER_get_name
SSL_connect
SSL_ctrl
SSL_CTX_add_client_CA
SSL_CTX_check_private_key
SSL_CTX_ctrl
SSL_CTX_free
SSL_CTX_get_cert_store
SSL_CTX_load_verify_dir
SSL_CTX_load_verify_file
SSL_CTX_new
SSL_CTX_sess_set_new_cb
SSL_CTX_set_alpn_protos
SSL_CTX_set_cert_store
SSL_CTX_set_cipher_list
SSL_CTX_set_ciphersuites
SSL_CTX_set_default_passwd_cb
SSL_CTX_set_default_passwd_cb_userdata
SSL_CTX_set_keylog_callback
SSL_CTX_set_msg_callback
SSL_CTX_set_next_proto_select_cb
SSL_CTX_set_options
SSL_CTX_set_post_handshake_auth
SSL_CTX_set_srp_password
SSL_CTX_set_srp_username
SSL_CTX_set_verify
SSL_CTX_use_certificate
SSL_CTX_use_certificate_chain_file
SSL_CTX_use_certificate_file
SSL_CTX_use_certificate
SSL_CTX_use_PrivateKey_file
SSL_CTX_use_PrivateKey
SSL_CTX_use_PrivateKey_file
SSL_free
SSL_get0_alpn_selected
SSL_get0_verified_chain
SSL_get1_peer_certificate
SSL_get_certificate
SSL_get_current_cipher
SSL_get_error
SSL_get_ex_data
SSL_get_peer_cert_chain
SSL_get_peer_signature_type_nid
SSL_get_privatekey
SSL_get_shutdown
SSL_get_verify_result
SSL_get_version
SSL_new
SSL_pending
SSL_read
SSL_SESSION_free
SSL_set_bio
SSL_set0_rbio
SSL_set0_wbio
SSL_set_connect_state
SSL_set_ex_data
SSL_set_fd
SSL_set_session
SSL_shutdown
SSL_write
TLS_client_method
""".split())

# Combined requirements of nginx 1.18.0-6ubuntu14.4, and nginx 1.24.0,
# and fedora nginx 1.26.1-1.fc40.  extracted by running with LD_DEBUG=all
NGINX = set("""
d2i_SSL_SESSION
i2d_SSL_SESSION
OPENSSL_init_ssl
SSL_CIPHER_description
SSL_CIPHER_find
SSL_CIPHER_get_id
SSL_CIPHER_get_name
SSL_clear_options
SSL_CONF_cmd
SSL_CONF_cmd_value_type
SSL_CONF_CTX_finish
SSL_CONF_CTX_free
SSL_CONF_CTX_new
SSL_CONF_CTX_set_flags
SSL_CONF_CTX_set_ssl_ctx
SSL_ctrl
SSL_CTX_add_custom_ext
SSL_CTX_callback_ctrl
SSL_CTX_clear_options
SSL_CTX_ctrl
SSL_CTX_free
SSL_CTX_get_cert_store
SSL_CTX_get_client_CA_list
SSL_CTX_get_ex_data
SSL_CTX_get_max_early_data
SSL_CTX_get_options
SSL_CTX_get_timeout
SSL_CTX_get_verify_callback
SSL_CTX_get_verify_depth
SSL_CTX_get_verify_mode
SSL_CTX_has_client_custom_ext
SSL_CTX_load_verify_locations
SSL_CTX_new
SSL_CTX_remove_session
SSL_CTX_sess_set_get_cb
SSL_CTX_sess_set_new_cb
SSL_CTX_sess_set_remove_cb
SSL_CTX_set_alpn_protos
SSL_CTX_set_alpn_select_cb
SSL_CTX_set_cert_cb
SSL_CTX_set_cipher_list
SSL_CTX_set_client_CA_list
SSL_CTX_set_ex_data
SSL_CTX_set_info_callback
SSL_CTX_set_keylog_callback
SSL_CTX_set_max_early_data
SSL_CTX_set_next_protos_advertised_cb
SSL_CTX_set_options
SSL_CTX_set_session_id_context
SSL_CTX_set_timeout
SSL_CTX_set_verify_depth
SSL_CTX_set_verify
SSL_CTX_set_verify_depth
SSL_CTX_use_certificate
SSL_CTX_use_PrivateKey
SSL_do_handshake
SSL_free
SSL_get0_alpn_selected
SSL_get0_next_proto_negotiated
SSL_get0_verified_chain
SSL_get1_peer_certificate
SSL_get1_session
SSL_get_certificate
SSL_get_current_cipher
SSL_get_error
SSL_get_ex_data
SSL_get_ex_data_X509_STORE_CTX_idx
SSL_get_options
SSL_get_peer_cert_chain
SSL_get_rbio
SSL_get_servername
SSL_get_session
SSL_get_shutdown
SSL_get_SSL_CTX
SSL_get_verify_result
SSL_get_version
SSL_get_wbio
SSL_in_init
SSL_is_init_finished
SSL_load_client_CA_file
SSL_new
SSL_read_early_data
SSL_read
SSL_read_early_data
SSL_select_next_proto
SSL_sendfile
SSL_SESSION_free
SSL_SESSION_get_id
SSL_SESSION_get_time
SSL_SESSION_get_timeout
SSL_session_reused
SSL_SESSION_set1_id_context
SSL_SESSION_set_time
SSL_SESSION_set_timeout
SSL_SESSION_up_ref
SSL_set_accept_state
SSL_set_bio
SSL_set_connect_state
SSL_set_ex_data
SSL_set_fd
SSL_set_max_early_data
SSL_set_msg_callback
SSL_set_options
SSL_set_quiet_shutdown
SSL_set_session
SSL_set_shutdown
SSL_set_SSL_CTX
SSL_set_verify_depth
SSL_set_verify
SSL_set_verify_depth
SSL_shutdown
SSL_use_certificate
SSL_use_PrivateKey
SSL_version
SSL_write_early_data
SSL_write
SSL_write_early_data
TLS_method
""".split())

# Requirements of haproxy 2.8.5-1ubuntu3.3
HAPROXY = set("""
d2i_SSL_SESSION
i2d_SSL_SESSION
SSL_CIPHER_find
SSL_CIPHER_get_auth_nid
SSL_CIPHER_get_bits
SSL_CIPHER_get_id
SSL_CIPHER_get_name
SSL_client_hello_get0_ciphers
SSL_client_hello_get0_ext
SSL_ctrl
SSL_CTX_add_custom_ext
SSL_CTX_add_server_custom_ext
SSL_CTX_callback_ctrl
SSL_CTX_check_private_key
SSL_CTX_ctrl
SSL_CTX_free
SSL_CTX_get0_privatekey
SSL_CTX_get_cert_store
SSL_CTX_get_client_CA_list
SSL_CTX_get_ex_data
SSL_CTX_get_verify_mode
SSL_CTX_has_client_custom_ext
SSL_CTX_new
SSL_CTX_sess_set_get_cb
SSL_CTX_sess_set_new_cb
SSL_CTX_sess_set_remove_cb
SSL_CTX_set0_tmp_dh_pkey
SSL_CTX_set_alpn_protos
SSL_CTX_set_alpn_select_cb
SSL_CTX_set_cipher_list
SSL_CTX_set_ciphersuites
SSL_CTX_set_client_CA_list
SSL_CTX_set_client_hello_cb
SSL_CTX_set_ex_data
SSL_CTX_set_info_callback
SSL_CTX_set_keylog_callback
SSL_CTX_set_msg_callback
SSL_CTX_set_next_protos_advertised_cb
SSL_CTX_set_next_proto_select_cb
SSL_CTX_set_options
SSL_CTX_set_session_id_context
SSL_CTX_set_timeout
SSL_CTX_set_tlsext_ticket_key_evp_cb
SSL_CTX_set_verify
SSL_CTX_up_ref
SSL_CTX_use_certificate
SSL_CTX_use_PrivateKey
SSL_do_handshake
SSL_dup_CA_list
SSL_free
SSL_get0_alpn_selected
SSL_get0_next_proto_negotiated
SSL_get0_verified_chain
SSL_get1_peer_certificate
SSL_get_all_async_fds
SSL_get_certificate
SSL_get_changed_async_fds
SSL_get_client_random
SSL_get_current_cipher
SSL_get_early_data_status
SSL_get_error
SSL_get_ex_data
SSL_get_ex_data_X509_STORE_CTX_idx
SSL_get_finished
SSL_get_peer_cert_chain
SSL_get_peer_finished
SSL_get_privatekey
SSL_get_rbio
SSL_get_servername
SSL_get_server_random
SSL_get_session
SSL_get_SSL_CTX
SSL_get_state
SSL_get_verify_result
SSL_get_version
SSL_get_wbio
SSL_is_init_finished
SSL_new
SSL_peek
SSL_read
SSL_read_early_data
SSL_renegotiate_pending
SSL_select_next_proto
SSL_SESSION_free
SSL_SESSION_get_id
SSL_SESSION_get_master_key
SSL_SESSION_get_max_early_data
SSL_session_reused
SSL_SESSION_set1_id
SSL_SESSION_set1_id_context
SSL_set_accept_state
SSL_set_alpn_protos
SSL_set_bio
SSL_set_client_CA_list
SSL_set_connect_state
SSL_set_ex_data
SSL_set_max_early_data
SSL_set_msg_callback
SSL_set_quiet_shutdown
SSL_set_session
SSL_set_SSL_CTX
SSL_set_verify
SSL_shutdown
SSL_waiting_for_async
SSL_write
SSL_write_early_data
TLS_client_method
TLS_server_method
""".split())


TABLE_HEADER = "| Symbol | Libraries | curl[^curl] | nginx[^nginx] | haproxy[^haproxy] | implemented? |"

INTRO = """The table lists every function that libssl exports in OpenSSL 3 or OpenSSL 4. The Libraries column
says which of them exports it. A check mark in the implemented column means that BlazeSSL implements the function.
A warning sign means that the function is a stub. A stub reports that the function is not supported.

The curl, nginx and haproxy columns mark the functions that these programs need. The symbol links to the
OpenSSL manual page for the function, where there is one.
"""

FOOTNOTES = """
[^stub]: symbol exists, but just returns an error.
[^deprecatedin_1_1_0]: deprecated in openssl 1.1.0
[^deprecatedin_3_0]: deprecated in openssl 3.0
[^deprecatedin_3_4]: deprecated in openssl 3.4
[^deprecatedin_4_0]: deprecated in openssl 4.0
[^deprecatedin_4_1]: deprecated in openssl 4.1
[^ech]: encrypted client hello (ECH)
[^stdio]: depends on C stdio `FILE*`
[^ct]: certificate transparency-specific (NYI in rustls)
[^nextprotoneg]: next protocol negotiation (NPN) feature -- non-standard precursor to ALPN
[^srp]: SRP-specific
[^srtp]: SRTP-specific
[^quic]: QUIC-specific
[^psk]: pre-shared-key-specific
[^sock]: specific to platforms with file descriptors
[^unit_test]: access to openssl internals for unit testing
[^ssl_trace]: protocol tracing API
[^dtls1_2_method]: DTLS 1.2-specific
[^dtls1_method]: DTLS 1.0-specific
[^dh]: Diffie-Hellman-specific
[^ssl3_method]: SSL 3.0-specific
[^tls1_method]: TLS 1.0-specific
[^tls1_1_method]: TLS 1.1-specific
[^tls1_2_method]: TLS 1.2-specific
[^engine]: openssl ENGINE-specific
[^curl]: combined requirements of curl 7.81.0-1ubuntu1.15 (ubuntu 22.04), and curl 8.5.0 (ubuntu 24.04)
[^nginx]: combined requirements of nginx 1.18.0-6ubuntu14.4 (ubuntu 22.04), and nginx 1.24.0 (ubuntu 24.04), and fedora nginx 1.26.1-1.fc40
[^haproxy]: haproxy 2.8.5-1ubuntu3.3 (ubuntu 24.04)"""


def table():
    lines = [TABLE_HEADER, "|---|---|---|---|---|---|"]
    for i in sorted(items.keys()):
        lines.append(
            "| "
            + " ".join(filter(None, [symbol(i), flags(items[i])]))
            + " | "
            + libs[i]
            + " | "
            + curl_p(i)
            + " | "
            + nginx_p(i)
            + " | "
            + haproxy_p(i)
            + " | "
            + impl_p(i)
            + " |"
        )
    return "\n".join(lines) + "\n"


def body():
    rows = table()
    used = set(re.findall(r"\[\^([a-z0-9_]+)\]", rows))
    notes = dict(re.findall(r"^\[\^([a-z0-9_]+)\]: (.*)$", FOOTNOTES, re.M))
    missing = used - set(notes)
    assert not missing, "no footnote text for %s" % sorted(missing)
    # A blank line between the definitions keeps each one a separate paragraph.
    footnotes = "".join("\n[^%s]: %s\n" % (n, t) for n, t in notes.items() if n in used)
    return INTRO + "\n" + rows + footnotes


if __name__ == "__main__":
    (root / "MATRIX.md").write_text("# Function matrix\n\n" + body())
    (root / "docs" / "manual" / "functions.md").write_text("# Function matrix\n\n" + body())
