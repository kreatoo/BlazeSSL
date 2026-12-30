# Function matrix

The table lists every function that libssl exports in OpenSSL 3 or OpenSSL 4. The Libraries column
says which of them exports it. A check mark in the implemented column means that BlazeSSL implements the function.
A warning sign means that the function is a stub. A stub reports that the function is not supported.

The curl, nginx and haproxy columns mark the functions that these programs need. The symbol links to the
OpenSSL manual page for the function, where there is one.

| Symbol | Libraries | curl[^curl] | nginx[^nginx] | haproxy[^haproxy] | implemented? |
|---|---|---|---|---|---|
| [`BIO_f_ssl`](https://docs.openssl.org/master/man3/BIO_f_ssl/) | 3, 4 | ✅ |  |  | ✅ |
| [`BIO_new_buffer_ssl_connect`](https://docs.openssl.org/master/man3/BIO_f_ssl/) | 3, 4 |  |  |  | ✅ |
| [`BIO_new_ssl`](https://docs.openssl.org/master/man3/BIO_f_ssl/) | 3, 4 |  |  |  | ✅ |
| [`BIO_new_ssl_connect`](https://docs.openssl.org/master/man3/BIO_f_ssl/) | 3, 4 |  |  |  | ✅ |
| [`BIO_ssl_copy_session_id`](https://docs.openssl.org/master/man3/BIO_f_ssl/) | 3, 4 |  |  |  | ✅ |
| [`BIO_ssl_shutdown`](https://docs.openssl.org/master/man3/BIO_f_ssl/) | 3, 4 |  |  |  | ✅ |
| [`DTLS_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`DTLS_get_data_mtu`](https://docs.openssl.org/master/man3/DTLS_get_data_mtu/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`DTLS_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`DTLS_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`DTLS_set_timer_cb`](https://docs.openssl.org/master/man3/DTLS_set_timer_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`DTLSv1_2_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^dtls1_2_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`DTLSv1_2_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^dtls1_2_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`DTLSv1_2_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^dtls1_2_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`DTLSv1_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^dtls1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`DTLSv1_listen`](https://docs.openssl.org/master/man3/DTLSv1_listen/) [^sock] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`DTLSv1_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^dtls1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`DTLSv1_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^dtls1_method] | 3 |  |  |  | ⚠️ [^stub] |
| `ERR_load_SSL_strings` [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`OPENSSL_cipher_name`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`OPENSSL_init_ssl`](https://docs.openssl.org/master/man3/OPENSSL_init_ssl/) | 3, 4 | ✅ | ✅ |  | ✅ |
| [`OSSL_ECHSTORE_downselect`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_flush_keys`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_free`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_get1_info`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_new`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_new_config`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_num_entries`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_num_keys`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_read_echconfiglist`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_read_pem`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_set1_key_and_read_pem`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_ECHSTORE_write_pem`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_QUIC_client_method`](https://docs.openssl.org/master/man3/OSSL_QUIC_client_method/) [^quic] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_QUIC_client_thread_method`](https://docs.openssl.org/master/man3/OSSL_QUIC_client_method/) [^quic] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_QUIC_method`](https://docs.openssl.org/master/man3/OSSL_QUIC_client_method/) [^quic] | 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_QUIC_server_method`](https://docs.openssl.org/master/man3/OSSL_QUIC_client_method/) [^quic] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`OSSL_default_cipher_list`](https://docs.openssl.org/master/man3/SSL_CTX_set_cipher_list/) | 3, 4 |  |  |  | ✅ |
| [`OSSL_default_ciphersuites`](https://docs.openssl.org/master/man3/SSL_CTX_set_cipher_list/) | 3, 4 |  |  |  | ✅ |
| [`PEM_read_SSL_SESSION`](https://docs.openssl.org/master/man3/PEM_read_CMS/) [^stdio] | 3, 4 |  |  |  | ✅ |
| [`PEM_read_bio_SSL_SESSION`](https://docs.openssl.org/master/man3/PEM_read_CMS/) | 3, 4 |  |  |  | ✅ |
| [`PEM_write_SSL_SESSION`](https://docs.openssl.org/master/man3/PEM_read_CMS/) [^stdio] | 3, 4 |  |  |  | ✅ |
| [`PEM_write_bio_SSL_SESSION`](https://docs.openssl.org/master/man3/PEM_read_CMS/) | 3, 4 |  |  |  | ✅ |
| `SRP_Calc_A_param` [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CIPHER_description`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CIPHER_find`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CIPHER_get_auth_nid`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CIPHER_get_bits`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CIPHER_get_cipher_nid`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CIPHER_get_digest_nid`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CIPHER_get_handshake_digest`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CIPHER_get_id`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CIPHER_get_kx_nid`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CIPHER_get_name`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CIPHER_get_protocol_id`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CIPHER_get_version`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CIPHER_is_aead`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CIPHER_standard_name`](https://docs.openssl.org/master/man3/SSL_CIPHER_get_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_COMP_add_compression_method`](https://docs.openssl.org/master/man3/SSL_COMP_add_compression_method/) | 3, 4 |  |  |  | ✅ |
| [`SSL_COMP_get0_name`](https://docs.openssl.org/master/man3/SSL_COMP_add_compression_method/) | 3, 4 |  |  |  | ✅ |
| [`SSL_COMP_get_compression_methods`](https://docs.openssl.org/master/man3/SSL_COMP_add_compression_method/) | 3, 4 |  |  |  | ✅ |
| [`SSL_COMP_get_id`](https://docs.openssl.org/master/man3/SSL_COMP_add_compression_method/) | 3, 4 |  |  |  | ✅ |
| `SSL_COMP_get_name` | 3, 4 |  |  |  | ✅ |
| `SSL_COMP_set0_compression_methods` | 3, 4 |  |  |  | ✅ |
| [`SSL_CONF_CTX_clear_flags`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_set_flags/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CONF_CTX_finish`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_set_ssl_ctx/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CONF_CTX_free`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_new/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CONF_CTX_new`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_new/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CONF_CTX_set1_prefix`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_set1_prefix/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CONF_CTX_set_flags`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_set_flags/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CONF_CTX_set_ssl`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_set_ssl_ctx/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CONF_CTX_set_ssl_ctx`](https://docs.openssl.org/master/man3/SSL_CONF_CTX_set_ssl_ctx/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CONF_cmd`](https://docs.openssl.org/master/man3/SSL_CONF_cmd/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CONF_cmd_argv`](https://docs.openssl.org/master/man3/SSL_CONF_cmd_argv/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CONF_cmd_value_type`](https://docs.openssl.org/master/man3/SSL_CONF_cmd/) | 3, 4 |  | ✅ |  | ✅ |
| `SSL_CTX_SRP_CTX_free` [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_CTX_SRP_CTX_init` [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_add1_to_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_add_client_CA`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_add_client_custom_ext`](https://docs.openssl.org/master/man3/SSL_extension_supported/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_add_custom_ext`](https://docs.openssl.org/master/man3/SSL_extension_supported/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_add_server_custom_ext`](https://docs.openssl.org/master/man3/SSL_extension_supported/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CTX_add_session`](https://docs.openssl.org/master/man3/SSL_CTX_add_session/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_callback_ctrl`](https://docs.openssl.org/master/man3/SSL_CTX_ctrl/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_check_private_key`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 | ✅ |  | ✅ | ✅ |
| [`SSL_CTX_clear_options`](https://docs.openssl.org/master/man3/SSL_CTX_set_options/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_compress_certs`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_config`](https://docs.openssl.org/master/man3/SSL_CTX_config/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_ct_is_enabled`](https://docs.openssl.org/master/man3/SSL_CTX_set_ct_validation_callback/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_ctrl`](https://docs.openssl.org/master/man3/SSL_CTX_ctrl/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_dane_clear_flags`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_dane_enable`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_dane_mtype_set`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_dane_set_flags`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_ech_set1_outer_alpn_protos`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_ech_set_callback`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_enable_ct`](https://docs.openssl.org/master/man3/SSL_CTX_set_ct_validation_callback/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_flush_sessions`](https://docs.openssl.org/master/man3/SSL_CTX_flush_sessions/) [^deprecatedin_3_4] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_flush_sessions_ex`](https://docs.openssl.org/master/man3/SSL_CTX_flush_sessions/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_free`](https://docs.openssl.org/master/man3/SSL_CTX_free/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_get0_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get0_alpn_protos`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) | 4 |  |  |  | ✅ |
| `SSL_CTX_get0_certificate` | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get0_client_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_CTX_get0_ctlog_store` [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get0_param`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| `SSL_CTX_get0_privatekey` | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CTX_get0_security_ex_data`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get0_server_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get1_compressed_cert`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get1_echstore`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get_cert_store`](https://docs.openssl.org/master/man3/SSL_CTX_set_cert_store/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_get_ciphers`](https://docs.openssl.org/master/man3/SSL_get_ciphers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_client_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_get_client_cert_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_cert_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_default_passwd_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_default_passwd_cb_userdata`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_domain_flags`](https://docs.openssl.org/master/man3/SSL_CTX_set_domain_flags/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get_ex_data`](https://docs.openssl.org/master/man3/BIO_get_ex_new_index/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_get_info_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_info_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_keylog_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_keylog_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_get_num_tickets`](https://docs.openssl.org/master/man3/SSL_CTX_set_num_tickets/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_options`](https://docs.openssl.org/master/man3/SSL_CTX_set_options/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_get_quiet_shutdown`](https://docs.openssl.org/master/man3/SSL_CTX_set_quiet_shutdown/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_record_padding_callback_arg`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_recv_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get_security_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_get_security_level`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_ssl_method`](https://docs.openssl.org/master/man3/SSL_CTX_set_ssl_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_get_timeout`](https://docs.openssl.org/master/man3/SSL_CTX_set_timeout/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_get_verify_callback`](https://docs.openssl.org/master/man3/SSL_CTX_get_verify_mode/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_get_verify_depth`](https://docs.openssl.org/master/man3/SSL_CTX_get_verify_mode/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_get_verify_mode`](https://docs.openssl.org/master/man3/SSL_CTX_get_verify_mode/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_has_client_custom_ext`](https://docs.openssl.org/master/man3/SSL_CTX_has_client_custom_ext/) | 3, 4 |  | ✅ | ✅ | ⚠️ [^stub] |
| [`SSL_CTX_is_quic`](https://docs.openssl.org/master/man3/SSL_get_version/) | 4 |  |  |  | ✅ |
| [`SSL_CTX_is_server`](https://docs.openssl.org/master/man3/SSL_get_version/) | 4 |  |  |  | ✅ |
| [`SSL_CTX_load_verify_dir`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_load_verify_file`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_load_verify_locations`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_load_verify_store`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_new`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_new_ex`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_remove_session`](https://docs.openssl.org/master/man3/SSL_CTX_add_session/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_sess_get_get_cb`](https://docs.openssl.org/master/man3/SSL_CTX_sess_set_get_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_sess_get_new_cb`](https://docs.openssl.org/master/man3/SSL_CTX_sess_set_get_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_sess_get_remove_cb`](https://docs.openssl.org/master/man3/SSL_CTX_sess_set_get_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_sess_set_get_cb`](https://docs.openssl.org/master/man3/SSL_CTX_sess_set_get_cb/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_sess_set_new_cb`](https://docs.openssl.org/master/man3/SSL_CTX_sess_set_get_cb/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_sess_set_remove_cb`](https://docs.openssl.org/master/man3/SSL_CTX_sess_set_get_cb/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_sessions`](https://docs.openssl.org/master/man3/SSL_CTX_sessions/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set0_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| `SSL_CTX_set0_ctlog_store` [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set0_security_ex_data`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set0_tmp_dh_pkey`](https://docs.openssl.org/master/man3/SSL_CTX_set_tmp_dh_callback/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CTX_set1_cert_comp_preference`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set1_cert_store`](https://docs.openssl.org/master/man3/SSL_CTX_set_cert_store/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set1_client_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set1_compressed_cert`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set1_echstore`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set1_param`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set1_server_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_allow_early_data_cb`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_alpn_protos`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_alpn_select_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_async_callback`](https://docs.openssl.org/master/man3/SSL_set_async_callback/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_async_callback_arg`](https://docs.openssl.org/master/man3/SSL_set_async_callback/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_block_padding`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_block_padding_ex`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_cert_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_cert_cb/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_set_cert_store`](https://docs.openssl.org/master/man3/SSL_CTX_set_cert_store/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_set_cert_verify_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_cert_verify_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_cipher_list`](https://docs.openssl.org/master/man3/SSL_CTX_set_cipher_list/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_ciphersuites`](https://docs.openssl.org/master/man3/SSL_CTX_set_cipher_list/) | 3, 4 | ✅ |  | ✅ | ✅ |
| [`SSL_CTX_set_client_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_client_cert_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_cert_cb/) | 3, 4 |  |  |  | ✅ |
| `SSL_CTX_set_client_cert_engine` [^engine] | 3 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_client_hello_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CTX_set_cookie_generate_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_stateless_cookie_generate_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_cookie_verify_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_stateless_cookie_generate_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_ct_validation_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_ct_validation_callback/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_ctlog_list_file`](https://docs.openssl.org/master/man3/SSL_CTX_set_ctlog_list_file/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_default_ctlog_list_file`](https://docs.openssl.org/master/man3/SSL_CTX_set_ctlog_list_file/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_default_passwd_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_set_default_passwd_cb_userdata`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_set_default_read_buffer_len`](https://docs.openssl.org/master/man3/SSL_CTX_set_split_send_fragment/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_default_verify_dir`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_default_verify_file`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_default_verify_paths`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_default_verify_store`](https://docs.openssl.org/master/man3/SSL_CTX_load_verify_locations/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_domain_flags`](https://docs.openssl.org/master/man3/SSL_CTX_set_domain_flags/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_ex_data`](https://docs.openssl.org/master/man3/BIO_get_ex_new_index/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_generate_session_id`](https://docs.openssl.org/master/man3/SSL_CTX_set_generate_session_id/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_info_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_info_callback/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_keylog_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_keylog_callback/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_set_msg_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_msg_callback/) | 3, 4 | ✅ |  | ✅ | ✅ |
| [`SSL_CTX_set_new_pending_conn_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_new_pending_conn_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_next_proto_select_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) [^nextprotoneg] | 3, 4 | ✅ |  | ✅ | ⚠️ [^stub] |
| [`SSL_CTX_set_next_protos_advertised_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) [^nextprotoneg] | 3, 4 |  | ✅ | ✅ | ⚠️ [^stub] |
| `SSL_CTX_set_not_resumable_session_callback` | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_num_tickets`](https://docs.openssl.org/master/man3/SSL_CTX_set_num_tickets/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_options`](https://docs.openssl.org/master/man3/SSL_CTX_set_options/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_post_handshake_auth`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 | ✅ |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_psk_client_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_psk_client_callback/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_psk_find_session_callback`](https://docs.openssl.org/master/man3/SSL_CTX_use_psk_identity_hint/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_psk_server_callback`](https://docs.openssl.org/master/man3/SSL_CTX_use_psk_identity_hint/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_psk_use_session_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_psk_client_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_purpose`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_quiet_shutdown`](https://docs.openssl.org/master/man3/SSL_CTX_set_quiet_shutdown/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_record_padding_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_record_padding_callback_arg`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_recv_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_security_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_security_level`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_session_id_context`](https://docs.openssl.org/master/man3/SSL_CTX_set_session_id_context/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_session_ticket_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_session_ticket_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_srp_cb_arg`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_srp_client_pwd_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_srp_password`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 | ✅ |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_srp_strength`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_srp_username`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 | ✅ |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_srp_username_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_srp_verify_param_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_ssl_version`](https://docs.openssl.org/master/man3/SSL_CTX_set_ssl_version/) [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_stateless_cookie_generate_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_stateless_cookie_generate_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_stateless_cookie_verify_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_stateless_cookie_generate_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_timeout`](https://docs.openssl.org/master/man3/SSL_CTX_set_timeout/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_tlsext_max_fragment_length`](https://docs.openssl.org/master/man3/SSL_CTX_set_split_send_fragment/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_tlsext_ticket_key_evp_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_ticket_key_cb/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CTX_set_tlsext_use_srtp`](https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_use_srtp/) [^srtp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_set_tmp_dh_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_tmp_dh_callback/) [^deprecatedin_3_0] [^dh] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_trust`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_set_verify`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_set_verify_depth`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_CTX_up_ref`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_CTX_use_PrivateKey`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_use_PrivateKey_ASN1`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_use_PrivateKey_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_use_RSAPrivateKey`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_use_RSAPrivateKey_ASN1`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_use_RSAPrivateKey_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_use_cert_and_key`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_use_certificate`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_CTX_use_certificate_ASN1`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_use_certificate_chain_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_use_certificate_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_CTX_use_psk_identity_hint`](https://docs.openssl.org/master/man3/SSL_CTX_use_psk_identity_hint/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_CTX_use_serverinfo`](https://docs.openssl.org/master/man3/SSL_CTX_use_serverinfo/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_use_serverinfo_ex`](https://docs.openssl.org/master/man3/SSL_CTX_use_serverinfo/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_CTX_use_serverinfo_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_serverinfo/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_SESSION_dup`](https://docs.openssl.org/master/man3/SSL_SESSION_free/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_free`](https://docs.openssl.org/master/man3/SSL_SESSION_free/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_SESSION_get0_alpn_selected`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_hostname/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get0_cipher`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_cipher/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get0_hostname`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_hostname/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get0_id_context`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_id_context/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get0_peer`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_peer/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get0_peer_rpk`](https://docs.openssl.org/master/man3/SSL_get0_peer_rpk/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_SESSION_get0_ticket`](https://docs.openssl.org/master/man3/SSL_SESSION_has_ticket/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get0_ticket_appdata`](https://docs.openssl.org/master/man3/SSL_CTX_set_session_ticket_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get_compress_id`](https://docs.openssl.org/master/man3/SSL_SESSION_get_compress_id/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get_ex_data`](https://docs.openssl.org/master/man3/BIO_get_ex_new_index/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get_id`](https://docs.openssl.org/master/man3/SSL_SESSION_set1_id/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_SESSION_get_master_key`](https://docs.openssl.org/master/man3/SSL_get_client_random/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_SESSION_get_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_SESSION_get_max_fragment_length`](https://docs.openssl.org/master/man3/SSL_CTX_set_split_send_fragment/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_SESSION_get_protocol_version`](https://docs.openssl.org/master/man3/SSL_SESSION_get_protocol_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get_ticket_lifetime_hint`](https://docs.openssl.org/master/man3/SSL_SESSION_has_ticket/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get_time`](https://docs.openssl.org/master/man3/SSL_SESSION_get_time/) [^deprecatedin_3_4] | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_SESSION_get_time_ex`](https://docs.openssl.org/master/man3/SSL_SESSION_get_time/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_get_timeout`](https://docs.openssl.org/master/man3/SSL_SESSION_get_time/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_SESSION_has_ticket`](https://docs.openssl.org/master/man3/SSL_SESSION_has_ticket/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_is_resumable`](https://docs.openssl.org/master/man3/SSL_SESSION_is_resumable/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_new`](https://docs.openssl.org/master/man3/SSL_SESSION_free/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_print`](https://docs.openssl.org/master/man3/SSL_SESSION_print/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_print_fp`](https://docs.openssl.org/master/man3/SSL_SESSION_print/) [^stdio] | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_print_keylog`](https://docs.openssl.org/master/man3/SSL_SESSION_print/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set1_alpn_selected`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_hostname/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set1_hostname`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_hostname/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set1_id`](https://docs.openssl.org/master/man3/SSL_SESSION_set1_id/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_SESSION_set1_id_context`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_id_context/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_SESSION_set1_master_key`](https://docs.openssl.org/master/man3/SSL_get_client_random/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set1_ticket_appdata`](https://docs.openssl.org/master/man3/SSL_CTX_set_session_ticket_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_SESSION_set_cipher`](https://docs.openssl.org/master/man3/SSL_SESSION_get0_cipher/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set_ex_data`](https://docs.openssl.org/master/man3/BIO_get_ex_new_index/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set_protocol_version`](https://docs.openssl.org/master/man3/SSL_SESSION_get_protocol_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set_time`](https://docs.openssl.org/master/man3/SSL_SESSION_get_time/) [^deprecatedin_3_4] | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_SESSION_set_time_ex`](https://docs.openssl.org/master/man3/SSL_SESSION_get_time/) | 3, 4 |  |  |  | ✅ |
| [`SSL_SESSION_set_timeout`](https://docs.openssl.org/master/man3/SSL_SESSION_get_time/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_SESSION_up_ref`](https://docs.openssl.org/master/man3/SSL_SESSION_free/) | 3, 4 |  | ✅ |  | ✅ |
| `SSL_SRP_CTX_free` [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_SRP_CTX_init` [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_accept`](https://docs.openssl.org/master/man3/SSL_accept/) | 3, 4 |  |  |  | ✅ |
| [`SSL_accept_connection`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_accept_stream`](https://docs.openssl.org/master/man3/SSL_accept_stream/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_add1_dnsname`](https://docs.openssl.org/master/man3/SSL_set1_host/) | 4 |  |  |  | ✅ |
| [`SSL_add1_host`](https://docs.openssl.org/master/man3/SSL_set1_host/) [^deprecatedin_4_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_add1_ipaddr`](https://docs.openssl.org/master/man3/SSL_set1_host/) | 4 |  |  |  | ✅ |
| [`SSL_add1_to_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_add_client_CA`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_add_dir_cert_subjects_to_stack`](https://docs.openssl.org/master/man3/SSL_load_client_CA_file/) | 3, 4 |  |  |  | ✅ |
| [`SSL_add_expected_rpk`](https://docs.openssl.org/master/man3/SSL_get0_peer_rpk/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_add_file_cert_subjects_to_stack`](https://docs.openssl.org/master/man3/SSL_load_client_CA_file/) | 3, 4 |  |  |  | ✅ |
| `SSL_add_ssl_module` | 3, 4 |  |  |  | ✅ |
| [`SSL_add_store_cert_subjects_to_stack`](https://docs.openssl.org/master/man3/SSL_load_client_CA_file/) | 3, 4 |  |  |  | ✅ |
| [`SSL_alert_desc_string`](https://docs.openssl.org/master/man3/SSL_alert_type_string/) | 3, 4 |  |  |  | ✅ |
| [`SSL_alert_desc_string_long`](https://docs.openssl.org/master/man3/SSL_alert_type_string/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_alert_type_string`](https://docs.openssl.org/master/man3/SSL_alert_type_string/) | 3, 4 |  |  |  | ✅ |
| [`SSL_alert_type_string_long`](https://docs.openssl.org/master/man3/SSL_alert_type_string/) | 3, 4 |  |  |  | ✅ |
| [`SSL_alloc_buffers`](https://docs.openssl.org/master/man3/SSL_alloc_buffers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_bytes_to_cipher_list`](https://docs.openssl.org/master/man3/SSL_get_ciphers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_callback_ctrl`](https://docs.openssl.org/master/man3/SSL_CTX_ctrl/) | 3, 4 |  |  |  | ✅ |
| `SSL_certs_clear` | 3, 4 |  |  |  | ✅ |
| [`SSL_check_chain`](https://docs.openssl.org/master/man3/SSL_check_chain/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_check_private_key`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_clear`](https://docs.openssl.org/master/man3/SSL_clear/) | 3, 4 |  |  |  | ✅ |
| [`SSL_clear_options`](https://docs.openssl.org/master/man3/SSL_CTX_set_options/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_client_hello_get0_ciphers`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_client_hello_get0_compression_methods`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_client_hello_get0_ext`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_client_hello_get0_legacy_version`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_client_hello_get0_random`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_client_hello_get0_session_id`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_client_hello_get1_extensions_present`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_client_hello_get_extension_order`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_client_hello_isv2`](https://docs.openssl.org/master/man3/SSL_CTX_set_client_hello_cb/) [^deprecatedin_4_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_client_version`](https://docs.openssl.org/master/man3/SSL_get_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_compress_certs`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_config`](https://docs.openssl.org/master/man3/SSL_CTX_config/) | 3, 4 |  |  |  | ✅ |
| [`SSL_connect`](https://docs.openssl.org/master/man3/SSL_connect/) | 3, 4 | ✅ |  |  | ✅ |
| `SSL_copy_session_id` | 3, 4 |  |  |  | ✅ |
| [`SSL_ct_is_enabled`](https://docs.openssl.org/master/man3/SSL_CTX_set_ct_validation_callback/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ctrl`](https://docs.openssl.org/master/man3/SSL_CTX_ctrl/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_dane_clear_flags`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_dane_enable`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_dane_set_flags`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_dane_tlsa_add`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_do_handshake`](https://docs.openssl.org/master/man3/SSL_do_handshake/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_dup`](https://docs.openssl.org/master/man3/SSL_new/) | 3, 4 |  |  |  | ✅ |
| `SSL_dup_CA_list` | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_ech_get1_retry_config`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ech_get1_status`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ech_set1_grease_suite`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ech_set1_outer_alpn_protos`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ech_set1_outer_server_name`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ech_set1_server_names`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ech_set_callback`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_ech_set_grease_type`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_enable_ct`](https://docs.openssl.org/master/man3/SSL_CTX_set_ct_validation_callback/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_export_keying_material`](https://docs.openssl.org/master/man3/SSL_export_keying_material/) | 3, 4 |  |  |  | ✅ |
| [`SSL_export_keying_material_early`](https://docs.openssl.org/master/man3/SSL_export_keying_material/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_extension_supported`](https://docs.openssl.org/master/man3/SSL_extension_supported/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_free`](https://docs.openssl.org/master/man3/SSL_free/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_free_buffers`](https://docs.openssl.org/master/man3/SSL_alloc_buffers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get0_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get0_alpn_protos`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) | 4 |  |  |  | ✅ |
| [`SSL_get0_alpn_selected`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get0_client_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_connection`](https://docs.openssl.org/master/man3/SSL_get0_connection/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_get0_dane` | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_dane_authority`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_dane_tlsa`](https://docs.openssl.org/master/man3/SSL_CTX_dane_enable/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_domain`](https://docs.openssl.org/master/man3/SSL_new_domain/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_group_name`](https://docs.openssl.org/master/man3/SSL_get0_group_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get0_listener`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_next_proto_negotiated`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) [^nextprotoneg] | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_get0_param`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get0_peer_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get0_peer_certificate`](https://docs.openssl.org/master/man3/SSL_get_peer_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get0_peer_rpk`](https://docs.openssl.org/master/man3/SSL_get0_peer_rpk/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_peer_scts`](https://docs.openssl.org/master/man3/SSL_get0_peer_scts/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_peername`](https://docs.openssl.org/master/man3/SSL_set1_host/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get0_security_ex_data`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_server_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get0_shared_sigalg`](https://docs.openssl.org/master/man3/SSL_get_shared_sigalgs/) | 4 |  |  |  | ✅ |
| [`SSL_get0_sigalg`](https://docs.openssl.org/master/man3/SSL_get_shared_sigalgs/) | 4 |  |  |  | ✅ |
| [`SSL_get0_verified_chain`](https://docs.openssl.org/master/man3/SSL_get_peer_cert_chain/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get1_builtin_sigalgs`](https://docs.openssl.org/master/man3/SSL_get1_builtin_sigalgs/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get1_compressed_cert`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get1_echstore`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get1_peer_certificate`](https://docs.openssl.org/master/man3/SSL_get_peer_certificate/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get1_session`](https://docs.openssl.org/master/man3/SSL_get_session/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_get1_supported_ciphers`](https://docs.openssl.org/master/man3/SSL_get_ciphers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_SSL_CTX`](https://docs.openssl.org/master/man3/SSL_get_SSL_CTX/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_get_accept_connection_queue_len`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_accept_stream_queue_len`](https://docs.openssl.org/master/man3/SSL_accept_stream/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_all_async_fds`](https://docs.openssl.org/master/man3/SSL_get_all_async_fds/) | 3, 4 |  |  | ✅ | ⚠️ [^stub] |
| [`SSL_get_async_status`](https://docs.openssl.org/master/man3/SSL_set_async_callback/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_blocking_mode`](https://docs.openssl.org/master/man3/SSL_set_blocking_mode/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_certificate`](https://docs.openssl.org/master/man3/SSL_get_certificate/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get_changed_async_fds`](https://docs.openssl.org/master/man3/SSL_get_all_async_fds/) | 3, 4 |  |  | ✅ | ⚠️ [^stub] |
| [`SSL_get_cipher_list`](https://docs.openssl.org/master/man3/SSL_get_ciphers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_ciphers`](https://docs.openssl.org/master/man3/SSL_get_ciphers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_client_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_client_ciphers`](https://docs.openssl.org/master/man3/SSL_get_ciphers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_client_random`](https://docs.openssl.org/master/man3/SSL_get_client_random/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_get_conn_close_info`](https://docs.openssl.org/master/man3/SSL_get_conn_close_info/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_current_cipher`](https://docs.openssl.org/master/man3/SSL_get_current_cipher/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| `SSL_get_current_compression` | 3, 4 |  |  |  | ✅ |
| `SSL_get_current_expansion` | 3, 4 |  |  |  | ✅ |
| [`SSL_get_default_passwd_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_default_passwd_cb_userdata`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_default_timeout`](https://docs.openssl.org/master/man3/SSL_get_default_timeout/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_domain_flags`](https://docs.openssl.org/master/man3/SSL_CTX_set_domain_flags/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_early_data_status`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_get_error`](https://docs.openssl.org/master/man3/SSL_get_error/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get_event_timeout`](https://docs.openssl.org/master/man3/SSL_get_event_timeout/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_ex_data`](https://docs.openssl.org/master/man3/BIO_get_ex_new_index/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get_ex_data_X509_STORE_CTX_idx`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_get_fd`](https://docs.openssl.org/master/man3/SSL_get_fd/) | 3, 4 |  |  |  | ✅ |
| `SSL_get_finished` | 3, 4 |  |  | ✅ | ⚠️ [^stub] |
| [`SSL_get_handshake_rtt`](https://docs.openssl.org/master/man3/SSL_get_handshake_rtt/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_info_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_info_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_key_update_type`](https://docs.openssl.org/master/man3/SSL_key_update/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_negotiated_client_cert_type`](https://docs.openssl.org/master/man3/SSL_get0_peer_rpk/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_negotiated_server_cert_type`](https://docs.openssl.org/master/man3/SSL_get0_peer_rpk/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_num_tickets`](https://docs.openssl.org/master/man3/SSL_CTX_set_num_tickets/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_options`](https://docs.openssl.org/master/man3/SSL_CTX_set_options/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_get_peer_addr`](https://docs.openssl.org/master/man3/SSL_get_peer_addr/) | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_peer_cert_chain`](https://docs.openssl.org/master/man3/SSL_get_peer_cert_chain/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| `SSL_get_peer_finished` | 3, 4 |  |  | ✅ | ⚠️ [^stub] |
| [`SSL_get_peer_signature_type_nid`](https://docs.openssl.org/master/man3/SSL_get_peer_signature_nid/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_get_pending_cipher`](https://docs.openssl.org/master/man3/SSL_get_current_cipher/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_privatekey`](https://docs.openssl.org/master/man3/SSL_get_certificate/) | 3, 4 | ✅ |  | ✅ | ✅ |
| [`SSL_get_psk_identity`](https://docs.openssl.org/master/man3/SSL_get_psk_identity/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_get_psk_identity_hint`](https://docs.openssl.org/master/man3/SSL_get_psk_identity/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_get_quiet_shutdown`](https://docs.openssl.org/master/man3/SSL_CTX_set_quiet_shutdown/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_rbio`](https://docs.openssl.org/master/man3/SSL_get_rbio/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_get_read_ahead`](https://docs.openssl.org/master/man3/SSL_CTX_set_read_ahead/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_record_padding_callback_arg`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_recv_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_rfd`](https://docs.openssl.org/master/man3/SSL_get_fd/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_rpoll_descriptor`](https://docs.openssl.org/master/man3/SSL_get_rpoll_descriptor/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_security_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_security_level`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_selected_srtp_profile`](https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_use_srtp/) [^srtp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_server_random`](https://docs.openssl.org/master/man3/SSL_get_client_random/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_get_servername`](https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_servername_callback/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_get_servername_type`](https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_servername_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_session`](https://docs.openssl.org/master/man3/SSL_get_session/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_get_shared_ciphers`](https://docs.openssl.org/master/man3/SSL_get_ciphers/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_shared_sigalgs`](https://docs.openssl.org/master/man3/SSL_get_shared_sigalgs/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_shutdown`](https://docs.openssl.org/master/man3/SSL_set_shutdown/) | 3, 4 | ✅ | ✅ |  | ✅ |
| [`SSL_get_sigalgs`](https://docs.openssl.org/master/man3/SSL_get_shared_sigalgs/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_signature_type_nid`](https://docs.openssl.org/master/man3/SSL_get_peer_signature_nid/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_srp_N`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_srp_g`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_srp_userinfo`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_srp_username`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_srtp_profiles`](https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_use_srtp/) [^srtp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_ssl_method`](https://docs.openssl.org/master/man3/SSL_CTX_set_ssl_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_state`](https://docs.openssl.org/master/man3/SSL_in_init/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_get_stream_id`](https://docs.openssl.org/master/man3/SSL_get_stream_id/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_stream_read_error_code`](https://docs.openssl.org/master/man3/SSL_get_stream_read_state/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_stream_read_state`](https://docs.openssl.org/master/man3/SSL_get_stream_read_state/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_stream_type`](https://docs.openssl.org/master/man3/SSL_get_stream_id/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_stream_write_error_code`](https://docs.openssl.org/master/man3/SSL_get_stream_read_state/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_stream_write_state`](https://docs.openssl.org/master/man3/SSL_get_stream_read_state/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_value_uint`](https://docs.openssl.org/master/man3/SSL_get_value_uint/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_get_verify_callback`](https://docs.openssl.org/master/man3/SSL_CTX_get_verify_mode/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_verify_depth`](https://docs.openssl.org/master/man3/SSL_CTX_get_verify_mode/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_verify_mode`](https://docs.openssl.org/master/man3/SSL_CTX_get_verify_mode/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_verify_result`](https://docs.openssl.org/master/man3/SSL_get_verify_result/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get_version`](https://docs.openssl.org/master/man3/SSL_get_version/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_get_wbio`](https://docs.openssl.org/master/man3/SSL_get_rbio/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_get_wfd`](https://docs.openssl.org/master/man3/SSL_get_fd/) | 3, 4 |  |  |  | ✅ |
| [`SSL_get_wpoll_descriptor`](https://docs.openssl.org/master/man3/SSL_get_rpoll_descriptor/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_group_to_name`](https://docs.openssl.org/master/man3/SSL_group_to_name/) | 3, 4 |  |  |  | ✅ |
| [`SSL_handle_events`](https://docs.openssl.org/master/man3/SSL_handle_events/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_has_matching_session_id`](https://docs.openssl.org/master/man3/SSL_CTX_set_generate_session_id/) | 3, 4 |  |  |  | ✅ |
| [`SSL_has_pending`](https://docs.openssl.org/master/man3/SSL_pending/) | 3, 4 |  |  |  | ✅ |
| [`SSL_in_before`](https://docs.openssl.org/master/man3/SSL_in_init/) | 3, 4 |  |  |  | ✅ |
| [`SSL_in_init`](https://docs.openssl.org/master/man3/SSL_in_init/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_inject_net_dgram`](https://docs.openssl.org/master/man3/SSL_inject_net_dgram/) [^quic] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_is_connection`](https://docs.openssl.org/master/man3/SSL_get0_connection/) | 3, 4 |  |  |  | ✅ |
| [`SSL_is_domain`](https://docs.openssl.org/master/man3/SSL_new_domain/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_is_dtls`](https://docs.openssl.org/master/man3/SSL_get_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_is_init_finished`](https://docs.openssl.org/master/man3/SSL_in_init/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_is_listener`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_is_quic`](https://docs.openssl.org/master/man3/SSL_get_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_is_server`](https://docs.openssl.org/master/man3/SSL_set_connect_state/) | 3, 4 |  |  |  | ✅ |
| [`SSL_is_stream_local`](https://docs.openssl.org/master/man3/SSL_get_stream_id/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_is_tls`](https://docs.openssl.org/master/man3/SSL_get_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_key_update`](https://docs.openssl.org/master/man3/SSL_key_update/) | 3, 4 |  |  |  | ✅ |
| [`SSL_listen`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_listen_ex`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_load_client_CA_file`](https://docs.openssl.org/master/man3/SSL_load_client_CA_file/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_load_client_CA_file_ex`](https://docs.openssl.org/master/man3/SSL_load_client_CA_file/) | 3, 4 |  |  |  | ✅ |
| [`SSL_net_read_desired`](https://docs.openssl.org/master/man3/SSL_get_rpoll_descriptor/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_net_write_desired`](https://docs.openssl.org/master/man3/SSL_get_rpoll_descriptor/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_new`](https://docs.openssl.org/master/man3/SSL_new/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_new_domain`](https://docs.openssl.org/master/man3/SSL_new_domain/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_new_from_listener`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_new_listener`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_new_listener_from`](https://docs.openssl.org/master/man3/SSL_new_listener/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_new_session_ticket`](https://docs.openssl.org/master/man3/SSL_CTX_set_num_tickets/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_new_stream`](https://docs.openssl.org/master/man3/SSL_new_stream/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_peek`](https://docs.openssl.org/master/man3/SSL_read/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_peek_ex`](https://docs.openssl.org/master/man3/SSL_read/) | 3, 4 |  |  |  | ✅ |
| [`SSL_pending`](https://docs.openssl.org/master/man3/SSL_pending/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_poll`](https://docs.openssl.org/master/man3/SSL_poll/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_read`](https://docs.openssl.org/master/man3/SSL_read/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_read_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  | ✅ | ✅ | ⚠️ [^stub] |
| [`SSL_read_ex`](https://docs.openssl.org/master/man3/SSL_read/) | 3, 4 |  |  |  | ✅ |
| [`SSL_renegotiate`](https://docs.openssl.org/master/man3/SSL_key_update/) | 3, 4 |  |  |  | ✅ |
| [`SSL_renegotiate_abbreviated`](https://docs.openssl.org/master/man3/SSL_key_update/) | 3, 4 |  |  |  | ✅ |
| [`SSL_renegotiate_pending`](https://docs.openssl.org/master/man3/SSL_key_update/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_rstate_string`](https://docs.openssl.org/master/man3/SSL_rstate_string/) | 3, 4 |  |  |  | ✅ |
| [`SSL_rstate_string_long`](https://docs.openssl.org/master/man3/SSL_rstate_string/) | 3, 4 |  |  |  | ✅ |
| [`SSL_select_next_proto`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_sendfile`](https://docs.openssl.org/master/man3/SSL_write/) | 3, 4 |  | ✅ |  | ⚠️ [^stub] |
| [`SSL_session_reused`](https://docs.openssl.org/master/man3/SSL_session_reused/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_set0_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set0_rbio`](https://docs.openssl.org/master/man3/SSL_set_bio/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_set0_security_ex_data`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set0_tmp_dh_pkey`](https://docs.openssl.org/master/man3/SSL_CTX_set_tmp_dh_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set0_wbio`](https://docs.openssl.org/master/man3/SSL_set_bio/) | 3, 4 | ✅ |  |  | ✅ |
| [`SSL_set1_cert_comp_preference`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set1_client_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set1_compressed_cert`](https://docs.openssl.org/master/man3/SSL_CTX_set1_cert_comp_preference/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set1_dnsname`](https://docs.openssl.org/master/man3/SSL_set1_host/) | 4 |  |  |  | ✅ |
| [`SSL_set1_ech_config_list`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set1_echstore`](https://docs.openssl.org/master/man3/SSL_set1_echstore/) [^ech] | 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set1_host`](https://docs.openssl.org/master/man3/SSL_set1_host/) [^deprecatedin_4_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_set1_initial_peer_addr`](https://docs.openssl.org/master/man3/SSL_set1_initial_peer_addr/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set1_ipaddr`](https://docs.openssl.org/master/man3/SSL_set1_host/) | 4 |  |  |  | ✅ |
| [`SSL_set1_param`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set1_server_cert_type`](https://docs.openssl.org/master/man3/SSL_set1_server_cert_type/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_set_SSL_CTX` | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_set_accept_state`](https://docs.openssl.org/master/man3/SSL_set_connect_state/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_set_allow_early_data_cb`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_alpn_protos`](https://docs.openssl.org/master/man3/SSL_CTX_set_alpn_select_cb/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_set_async_callback`](https://docs.openssl.org/master/man3/SSL_set_async_callback/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_async_callback_arg`](https://docs.openssl.org/master/man3/SSL_set_async_callback/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_bio`](https://docs.openssl.org/master/man3/SSL_set_bio/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_set_block_padding`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_block_padding_ex`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_blocking_mode`](https://docs.openssl.org/master/man3/SSL_set_blocking_mode/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_cert_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_cert_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_cipher_list`](https://docs.openssl.org/master/man3/SSL_CTX_set_cipher_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_ciphersuites`](https://docs.openssl.org/master/man3/SSL_CTX_set_cipher_list/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_client_CA_list`](https://docs.openssl.org/master/man3/SSL_CTX_set0_CA_list/) | 3, 4 |  |  | ✅ | ✅ |
| [`SSL_set_connect_state`](https://docs.openssl.org/master/man3/SSL_set_connect_state/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_set_ct_validation_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_ct_validation_callback/) [^ct] | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_set_debug` [^deprecatedin_1_1_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_set_default_passwd_cb`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_default_passwd_cb_userdata`](https://docs.openssl.org/master/man3/SSL_CTX_set_default_passwd_cb/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_default_read_buffer_len`](https://docs.openssl.org/master/man3/SSL_CTX_set_split_send_fragment/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_default_stream_mode`](https://docs.openssl.org/master/man3/SSL_set_default_stream_mode/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_ex_data`](https://docs.openssl.org/master/man3/BIO_get_ex_new_index/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_set_fd`](https://docs.openssl.org/master/man3/SSL_set_fd/) [^sock] | 3, 4 | ✅ | ✅ |  | ✅ |
| [`SSL_set_generate_session_id`](https://docs.openssl.org/master/man3/SSL_CTX_set_generate_session_id/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_hostflags`](https://docs.openssl.org/master/man3/SSL_set1_host/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_incoming_stream_policy`](https://docs.openssl.org/master/man3/SSL_set_incoming_stream_policy/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_info_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_info_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_set_msg_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_msg_callback/) | 3, 4 |  | ✅ | ✅ | ✅ |
| `SSL_set_not_resumable_session_callback` | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_num_tickets`](https://docs.openssl.org/master/man3/SSL_CTX_set_num_tickets/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_options`](https://docs.openssl.org/master/man3/SSL_CTX_set_options/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_set_post_handshake_auth`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_psk_client_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_psk_client_callback/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_set_psk_find_session_callback`](https://docs.openssl.org/master/man3/SSL_CTX_use_psk_identity_hint/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_psk_server_callback`](https://docs.openssl.org/master/man3/SSL_CTX_use_psk_identity_hint/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_set_psk_use_session_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_psk_client_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_purpose`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_quic_tls_cbs`](https://docs.openssl.org/master/man3/SSL_set_quic_tls_cbs/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_quic_tls_early_data_enabled`](https://docs.openssl.org/master/man3/SSL_set_quic_tls_cbs/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_quic_tls_transport_params`](https://docs.openssl.org/master/man3/SSL_set_quic_tls_cbs/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_quiet_shutdown`](https://docs.openssl.org/master/man3/SSL_CTX_set_quiet_shutdown/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_set_read_ahead`](https://docs.openssl.org/master/man3/SSL_CTX_set_read_ahead/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_record_padding_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_record_padding_callback_arg`](https://docs.openssl.org/master/man3/SSL_CTX_set_record_padding_callback/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_recv_max_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_rfd`](https://docs.openssl.org/master/man3/SSL_set_fd/) [^sock] | 3, 4 |  |  |  | ✅ |
| [`SSL_set_security_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_security_level`](https://docs.openssl.org/master/man3/SSL_CTX_set_security_level/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_session`](https://docs.openssl.org/master/man3/SSL_set_session/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_set_session_id_context`](https://docs.openssl.org/master/man3/SSL_CTX_set_session_id_context/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_session_secret_cb`](https://docs.openssl.org/master/man3/SSL_set_session_secret_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_session_ticket_ext`](https://docs.openssl.org/master/man3/SSL_set_session_secret_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_session_ticket_ext_cb`](https://docs.openssl.org/master/man3/SSL_set_session_secret_cb/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_shutdown`](https://docs.openssl.org/master/man3/SSL_set_shutdown/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_set_srp_server_param`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_srp_server_param_pw`](https://docs.openssl.org/master/man3/SSL_CTX_set_srp_password/) [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_ssl_method`](https://docs.openssl.org/master/man3/SSL_CTX_set_ssl_version/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_tlsext_max_fragment_length`](https://docs.openssl.org/master/man3/SSL_CTX_set_split_send_fragment/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_tlsext_use_srtp`](https://docs.openssl.org/master/man3/SSL_CTX_set_tlsext_use_srtp/) [^srtp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_tmp_dh_callback`](https://docs.openssl.org/master/man3/SSL_CTX_set_tmp_dh_callback/) [^deprecatedin_3_0] [^dh] | 3, 4 |  |  |  | ✅ |
| [`SSL_set_trust`](https://docs.openssl.org/master/man3/SSL_CTX_get0_param/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_value_uint`](https://docs.openssl.org/master/man3/SSL_get_value_uint/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_set_verify`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`SSL_set_verify_depth`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_set_verify_result`](https://docs.openssl.org/master/man3/SSL_set_verify_result/) | 3, 4 |  |  |  | ✅ |
| [`SSL_set_wfd`](https://docs.openssl.org/master/man3/SSL_set_fd/) [^sock] | 3, 4 |  |  |  | ✅ |
| [`SSL_shutdown`](https://docs.openssl.org/master/man3/SSL_shutdown/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_shutdown_ex`](https://docs.openssl.org/master/man3/SSL_shutdown/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_srp_server_param_with_username` [^deprecatedin_3_0] [^srp] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_state_string`](https://docs.openssl.org/master/man3/SSL_state_string/) | 3, 4 |  |  |  | ✅ |
| [`SSL_state_string_long`](https://docs.openssl.org/master/man3/SSL_state_string/) | 3, 4 |  |  |  | ✅ |
| [`SSL_stateless`](https://docs.openssl.org/master/man3/DTLSv1_listen/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_stream_conclude`](https://docs.openssl.org/master/man3/SSL_stream_conclude/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_stream_reset`](https://docs.openssl.org/master/man3/SSL_stream_reset/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| `SSL_test_functions` [^deprecatedin_4_1] [^unit_test] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_trace`](https://docs.openssl.org/master/man3/SSL_CTX_set_msg_callback/) [^ssl_trace] | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_up_ref`](https://docs.openssl.org/master/man3/SSL_new/) | 3, 4 |  |  |  | ✅ |
| [`SSL_use_PrivateKey`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_use_PrivateKey_ASN1`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_use_PrivateKey_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_use_RSAPrivateKey`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_use_RSAPrivateKey_ASN1`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_use_RSAPrivateKey_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) [^deprecatedin_3_0] | 3, 4 |  |  |  | ✅ |
| [`SSL_use_cert_and_key`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_use_certificate`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_use_certificate_ASN1`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_use_certificate_chain_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_use_certificate_file`](https://docs.openssl.org/master/man3/SSL_CTX_use_certificate/) | 3, 4 |  |  |  | ✅ |
| [`SSL_use_psk_identity_hint`](https://docs.openssl.org/master/man3/SSL_CTX_use_psk_identity_hint/) [^psk] | 3, 4 |  |  |  | ✅ |
| [`SSL_verify_client_post_handshake`](https://docs.openssl.org/master/man3/SSL_CTX_set_verify/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSL_version`](https://docs.openssl.org/master/man3/SSL_get_version/) | 3, 4 |  | ✅ |  | ✅ |
| [`SSL_waiting_for_async`](https://docs.openssl.org/master/man3/SSL_get_all_async_fds/) | 3, 4 |  |  | ✅ | ⚠️ [^stub] |
| [`SSL_want`](https://docs.openssl.org/master/man3/SSL_want/) | 3, 4 |  |  |  | ✅ |
| [`SSL_write`](https://docs.openssl.org/master/man3/SSL_write/) | 3, 4 | ✅ | ✅ | ✅ | ✅ |
| [`SSL_write_early_data`](https://docs.openssl.org/master/man3/SSL_read_early_data/) | 3, 4 |  | ✅ | ✅ | ⚠️ [^stub] |
| [`SSL_write_ex`](https://docs.openssl.org/master/man3/SSL_write/) | 3, 4 |  |  |  | ✅ |
| [`SSL_write_ex2`](https://docs.openssl.org/master/man3/SSL_write/) | 3, 4 |  |  |  | ⚠️ [^stub] |
| [`SSLv3_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^ssl3_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`SSLv3_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^ssl3_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`SSLv3_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^ssl3_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`TLS_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 | ✅ |  | ✅ | ✅ |
| [`TLS_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 |  | ✅ |  | ✅ |
| [`TLS_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) | 3, 4 |  |  | ✅ | ✅ |
| [`TLSv1_1_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`TLSv1_1_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`TLSv1_1_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`TLSv1_2_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_2_method] | 3 |  |  |  | ✅ |
| [`TLSv1_2_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_2_method] | 3 |  |  |  | ✅ |
| [`TLSv1_2_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_2_method] | 3 |  |  |  | ✅ |
| [`TLSv1_client_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`TLSv1_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`TLSv1_server_method`](https://docs.openssl.org/master/man3/SSL_CTX_new/) [^deprecatedin_1_1_0] [^tls1_method] | 3 |  |  |  | ⚠️ [^stub] |
| [`d2i_SSL_SESSION`](https://docs.openssl.org/master/man3/d2i_SSL_SESSION/) | 3, 4 |  | ✅ | ✅ | ✅ |
| [`d2i_SSL_SESSION_ex`](https://docs.openssl.org/master/man3/d2i_SSL_SESSION/) | 3, 4 |  |  |  | ✅ |
| [`i2d_SSL_SESSION`](https://docs.openssl.org/master/man3/d2i_SSL_SESSION/) | 3, 4 |  | ✅ | ✅ | ✅ |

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

[^haproxy]: haproxy 2.8.5-1ubuntu3.3 (ubuntu 24.04)
