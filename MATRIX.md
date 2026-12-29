| Symbol | curl[^curl] | nginx[^nginx] | haproxy[^haproxy] | implemented? |
|---|---|---|---|---|
| `BIO_f_ssl`  | :white_check_mark: |  |  | :white_check_mark: |
| `BIO_new_buffer_ssl_connect`  |  |  |  | :exclamation: [^stub] |
| `BIO_new_ssl`  |  |  |  | :exclamation: [^stub] |
| `BIO_new_ssl_connect`  |  |  |  | :exclamation: [^stub] |
| `BIO_ssl_copy_session_id`  |  |  |  | :exclamation: [^stub] |
| `BIO_ssl_shutdown`  |  |  |  | :exclamation: [^stub] |
| `DTLS_client_method`  |  |  |  | :exclamation: [^stub] |
| `DTLS_get_data_mtu`  |  |  |  | :exclamation: [^stub] |
| `DTLS_method`  |  |  |  | :exclamation: [^stub] |
| `DTLS_server_method`  |  |  |  | :exclamation: [^stub] |
| `DTLS_set_timer_cb`  |  |  |  | :exclamation: [^stub] |
| `DTLSv1_2_client_method` [^deprecatedin_1_1_0] [^dtls1_2_method] |  |  |  | :exclamation: [^stub] |
| `DTLSv1_2_method` [^deprecatedin_1_1_0] [^dtls1_2_method] |  |  |  | :exclamation: [^stub] |
| `DTLSv1_2_server_method` [^deprecatedin_1_1_0] [^dtls1_2_method] |  |  |  | :exclamation: [^stub] |
| `DTLSv1_client_method` [^deprecatedin_1_1_0] [^dtls1_method] |  |  |  | :exclamation: [^stub] |
| `DTLSv1_listen` [^sock] |  |  |  | :exclamation: [^stub] |
| `DTLSv1_method` [^deprecatedin_1_1_0] [^dtls1_method] |  |  |  | :exclamation: [^stub] |
| `DTLSv1_server_method` [^deprecatedin_1_1_0] [^dtls1_method] |  |  |  | :exclamation: [^stub] |
| `ERR_load_SSL_strings` [^deprecatedin_3_0] |  |  |  | :white_check_mark: |
| `OPENSSL_cipher_name`  |  |  |  | :exclamation: [^stub] |
| `OPENSSL_init_ssl`  | :white_check_mark: | :white_check_mark: |  | :white_check_mark: |
| `OSSL_QUIC_client_method` [^quic] |  |  |  | :exclamation: [^stub] |
| `OSSL_QUIC_client_thread_method` [^quic] |  |  |  | :exclamation: [^stub] |
| `OSSL_QUIC_server_method` [^quic] |  |  |  | :exclamation: [^stub] |
| `OSSL_default_cipher_list`  |  |  |  | :exclamation: [^stub] |
| `OSSL_default_ciphersuites`  |  |  |  | :exclamation: [^stub] |
| `PEM_read_SSL_SESSION` [^stdio] |  |  |  | :exclamation: [^stub] |
| `PEM_read_bio_SSL_SESSION`  |  |  |  | :exclamation: [^stub] |
| `PEM_write_SSL_SESSION` [^stdio] |  |  |  | :exclamation: [^stub] |
| `PEM_write_bio_SSL_SESSION`  |  |  |  | :exclamation: [^stub] |
| `SRP_Calc_A_param` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CIPHER_description`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CIPHER_find`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CIPHER_get_auth_nid`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_CIPHER_get_bits`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_CIPHER_get_cipher_nid`  |  |  |  | :exclamation: [^stub] |
| `SSL_CIPHER_get_digest_nid`  |  |  |  | :exclamation: [^stub] |
| `SSL_CIPHER_get_handshake_digest`  |  |  |  | :exclamation: [^stub] |
| `SSL_CIPHER_get_id`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CIPHER_get_kx_nid`  |  |  |  | :white_check_mark: |
| `SSL_CIPHER_get_name`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CIPHER_get_protocol_id`  |  |  |  | :white_check_mark: |
| `SSL_CIPHER_get_version`  |  |  |  | :white_check_mark: |
| `SSL_CIPHER_is_aead`  |  |  |  | :white_check_mark: |
| `SSL_CIPHER_standard_name`  |  |  |  | :white_check_mark: |
| `SSL_COMP_add_compression_method`  |  |  |  | :exclamation: [^stub] |
| `SSL_COMP_get0_name`  |  |  |  | :exclamation: [^stub] |
| `SSL_COMP_get_compression_methods`  |  |  |  | :exclamation: [^stub] |
| `SSL_COMP_get_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_COMP_get_name`  |  |  |  | :exclamation: [^stub] |
| `SSL_COMP_set0_compression_methods`  |  |  |  | :exclamation: [^stub] |
| `SSL_CONF_CTX_clear_flags`  |  |  |  | :white_check_mark: |
| `SSL_CONF_CTX_finish`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CONF_CTX_free`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CONF_CTX_new`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CONF_CTX_set1_prefix`  |  |  |  | :white_check_mark: |
| `SSL_CONF_CTX_set_flags`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CONF_CTX_set_ssl`  |  |  |  | :white_check_mark: |
| `SSL_CONF_CTX_set_ssl_ctx`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CONF_cmd`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CONF_cmd_argv`  |  |  |  | :exclamation: [^stub] |
| `SSL_CONF_cmd_value_type`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_SRP_CTX_free` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_SRP_CTX_init` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_add1_to_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_add_client_CA`  | :white_check_mark: |  |  | :exclamation: [^stub] |
| `SSL_CTX_add_client_custom_ext`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_add_custom_ext`  |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_add_server_custom_ext`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_add_session`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_callback_ctrl`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_check_private_key`  | :white_check_mark: |  | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_clear_options`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_compress_certs`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_config`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_ct_is_enabled` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_ctrl`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_dane_clear_flags`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_dane_enable`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_dane_mtype_set`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_dane_set_flags`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_enable_ct` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_flush_sessions` [^deprecatedin_3_4] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_flush_sessions_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_free`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_get0_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get0_certificate`  |  |  |  | :white_check_mark: |
| `SSL_CTX_get0_client_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get0_ctlog_store` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get0_param`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get0_privatekey`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_get0_security_ex_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get0_server_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get1_compressed_cert`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_cert_store`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_get_ciphers`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_client_CA_list`  |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_get_client_cert_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_default_passwd_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_default_passwd_cb_userdata`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_domain_flags`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_ex_data`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_get_info_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_keylog_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_max_early_data`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_get_num_tickets`  |  |  |  | :white_check_mark: |
| `SSL_CTX_get_options`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_get_quiet_shutdown`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_record_padding_callback_arg`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_recv_max_early_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_security_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_security_level`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_ssl_method`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_get_timeout`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_get_verify_callback`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_get_verify_depth`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_get_verify_mode`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_has_client_custom_ext`  |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_load_verify_dir`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_CTX_load_verify_file`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_CTX_load_verify_locations`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_load_verify_store`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_new`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_new_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_remove_session`  |  | :white_check_mark: |  | :exclamation: [^stub] |
| `SSL_CTX_sess_get_get_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_sess_get_new_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_sess_get_remove_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_sess_set_get_cb`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_sess_set_new_cb`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_sess_set_remove_cb`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_sessions`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set0_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set0_ctlog_store` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set0_security_ex_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set0_tmp_dh_pkey`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_set1_cert_comp_preference`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set1_cert_store`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set1_client_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set1_compressed_cert`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set1_param`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set1_server_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_allow_early_data_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_alpn_protos`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_alpn_select_cb`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_async_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_async_callback_arg`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_block_padding`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_block_padding_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_cert_cb`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_set_cert_store`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_CTX_set_cert_verify_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_cipher_list`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_ciphersuites`  | :white_check_mark: |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_set_client_CA_list`  |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_set_client_cert_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_client_cert_engine` [^engine] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_client_hello_cb`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_cookie_generate_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_cookie_verify_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_ct_validation_callback` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_ctlog_list_file` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_default_ctlog_list_file` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_default_passwd_cb`  | :white_check_mark: |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_default_passwd_cb_userdata`  | :white_check_mark: |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_default_read_buffer_len`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_default_verify_dir`  |  |  |  | :white_check_mark: |
| `SSL_CTX_set_default_verify_file`  |  |  |  | :white_check_mark: |
| `SSL_CTX_set_default_verify_paths`  |  |  |  | :white_check_mark: |
| `SSL_CTX_set_default_verify_store`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_domain_flags`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_ex_data`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_generate_session_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_info_callback`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_keylog_callback`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_set_max_early_data`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_set_msg_callback`  | :white_check_mark: |  | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_new_pending_conn_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_next_proto_select_cb` [^nextprotoneg] | :white_check_mark: |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_set_next_protos_advertised_cb` [^nextprotoneg] |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_set_not_resumable_session_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_num_tickets`  |  |  |  | :white_check_mark: |
| `SSL_CTX_set_options`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_post_handshake_auth`  | :white_check_mark: |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_psk_client_callback` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_psk_find_session_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_psk_server_callback` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_psk_use_session_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_purpose`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_quiet_shutdown`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_record_padding_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_record_padding_callback_arg`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_recv_max_early_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_security_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_security_level`  |  |  |  | :white_check_mark: |
| `SSL_CTX_set_session_id_context`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_session_ticket_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_srp_cb_arg` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_srp_client_pwd_callback` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_srp_password` [^deprecatedin_3_0] [^srp] | :white_check_mark: |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_srp_strength` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_srp_username` [^deprecatedin_3_0] [^srp] | :white_check_mark: |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_srp_username_callback` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_srp_verify_param_callback` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_ssl_version` [^deprecatedin_3_0] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_stateless_cookie_generate_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_stateless_cookie_verify_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_timeout`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_tlsext_max_fragment_length`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_tlsext_ticket_key_evp_cb`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_CTX_set_tlsext_use_srtp` [^srtp] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_tmp_dh_callback` [^deprecatedin_3_0] [^dh] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_trust`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_set_verify`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_set_verify_depth`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_CTX_up_ref`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_use_PrivateKey`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_use_PrivateKey_ASN1`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_PrivateKey_file`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_CTX_use_RSAPrivateKey` [^deprecatedin_3_0] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_RSAPrivateKey_ASN1` [^deprecatedin_3_0] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_RSAPrivateKey_file` [^deprecatedin_3_0] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_cert_and_key`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_certificate`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_CTX_use_certificate_ASN1`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_certificate_chain_file`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_CTX_use_certificate_file`  | :white_check_mark: |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_psk_identity_hint` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_serverinfo`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_serverinfo_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_CTX_use_serverinfo_file`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_dup`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_free`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_SESSION_get0_alpn_selected`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get0_cipher`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get0_hostname`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get0_id_context`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get0_peer`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get0_peer_rpk`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get0_ticket`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get0_ticket_appdata`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get_compress_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get_ex_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get_id`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_SESSION_get_master_key`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_SESSION_get_max_early_data`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_SESSION_get_max_fragment_length`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get_protocol_version`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get_ticket_lifetime_hint`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_get_time` [^deprecatedin_3_4] |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_SESSION_get_time_ex`  |  |  |  | :white_check_mark: |
| `SSL_SESSION_get_timeout`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_SESSION_has_ticket`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_is_resumable`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_new`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_print`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_print_fp` [^stdio] |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_print_keylog`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set1_alpn_selected`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set1_hostname`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set1_id`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_SESSION_set1_id_context`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_SESSION_set1_master_key`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set1_ticket_appdata`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set_cipher`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set_ex_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set_max_early_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set_protocol_version`  |  |  |  | :exclamation: [^stub] |
| `SSL_SESSION_set_time` [^deprecatedin_3_4] |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_SESSION_set_time_ex`  |  |  |  | :white_check_mark: |
| `SSL_SESSION_set_timeout`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_SESSION_up_ref`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_SRP_CTX_free` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_SRP_CTX_init` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_accept`  |  |  |  | :white_check_mark: |
| `SSL_accept_connection`  |  |  |  | :exclamation: [^stub] |
| `SSL_accept_stream`  |  |  |  | :exclamation: [^stub] |
| `SSL_add1_host`  |  |  |  | :exclamation: [^stub] |
| `SSL_add1_to_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_add_client_CA`  |  |  |  | :exclamation: [^stub] |
| `SSL_add_dir_cert_subjects_to_stack`  |  |  |  | :exclamation: [^stub] |
| `SSL_add_expected_rpk`  |  |  |  | :exclamation: [^stub] |
| `SSL_add_file_cert_subjects_to_stack`  |  |  |  | :exclamation: [^stub] |
| `SSL_add_ssl_module`  |  |  |  | :exclamation: [^stub] |
| `SSL_add_store_cert_subjects_to_stack`  |  |  |  | :exclamation: [^stub] |
| `SSL_alert_desc_string`  |  |  |  | :white_check_mark: |
| `SSL_alert_desc_string_long`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_alert_type_string`  |  |  |  | :white_check_mark: |
| `SSL_alert_type_string_long`  |  |  |  | :white_check_mark: |
| `SSL_alloc_buffers`  |  |  |  | :exclamation: [^stub] |
| `SSL_bytes_to_cipher_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_callback_ctrl`  |  |  |  | :exclamation: [^stub] |
| `SSL_certs_clear`  |  |  |  | :exclamation: [^stub] |
| `SSL_check_chain`  |  |  |  | :exclamation: [^stub] |
| `SSL_check_private_key`  |  |  |  | :white_check_mark: |
| `SSL_clear`  |  |  |  | :exclamation: [^stub] |
| `SSL_clear_options`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_client_hello_get0_ciphers`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_client_hello_get0_compression_methods`  |  |  |  | :exclamation: [^stub] |
| `SSL_client_hello_get0_ext`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_client_hello_get0_legacy_version`  |  |  |  | :exclamation: [^stub] |
| `SSL_client_hello_get0_random`  |  |  |  | :exclamation: [^stub] |
| `SSL_client_hello_get0_session_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_client_hello_get1_extensions_present`  |  |  |  | :exclamation: [^stub] |
| `SSL_client_hello_get_extension_order`  |  |  |  | :exclamation: [^stub] |
| `SSL_client_hello_isv2`  |  |  |  | :exclamation: [^stub] |
| `SSL_client_version`  |  |  |  | :exclamation: [^stub] |
| `SSL_compress_certs`  |  |  |  | :exclamation: [^stub] |
| `SSL_config`  |  |  |  | :exclamation: [^stub] |
| `SSL_connect`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_copy_session_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_ct_is_enabled` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_ctrl`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_dane_clear_flags`  |  |  |  | :exclamation: [^stub] |
| `SSL_dane_enable`  |  |  |  | :exclamation: [^stub] |
| `SSL_dane_set_flags`  |  |  |  | :exclamation: [^stub] |
| `SSL_dane_tlsa_add`  |  |  |  | :exclamation: [^stub] |
| `SSL_do_handshake`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_dup`  |  |  |  | :exclamation: [^stub] |
| `SSL_dup_CA_list`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_enable_ct` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_export_keying_material`  |  |  |  | :exclamation: [^stub] |
| `SSL_export_keying_material_early`  |  |  |  | :exclamation: [^stub] |
| `SSL_extension_supported`  |  |  |  | :exclamation: [^stub] |
| `SSL_free`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_free_buffers`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_alpn_selected`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get0_client_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_connection`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_dane`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_dane_authority`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_dane_tlsa`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_domain`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_group_name`  |  |  |  | :white_check_mark: |
| `SSL_get0_listener`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_next_proto_negotiated` [^nextprotoneg] |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get0_param`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_peer_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_peer_certificate`  |  |  |  | :white_check_mark: |
| `SSL_get0_peer_rpk`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_peer_scts` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_get0_peername`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_security_ex_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_server_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_get0_verified_chain`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get1_builtin_sigalgs`  |  |  |  | :exclamation: [^stub] |
| `SSL_get1_compressed_cert`  |  |  |  | :exclamation: [^stub] |
| `SSL_get1_peer_certificate`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get1_session`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_get1_supported_ciphers`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_SSL_CTX`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_accept_connection_queue_len`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_accept_stream_queue_len`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_all_async_fds`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get_async_status`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_blocking_mode`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_certificate`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_changed_async_fds`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get_cipher_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_ciphers`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_client_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_client_ciphers`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_client_random`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get_conn_close_info`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_current_cipher`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_current_compression`  |  |  |  | :white_check_mark: |
| `SSL_get_current_expansion`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_default_passwd_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_default_passwd_cb_userdata`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_default_timeout`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_domain_flags`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_early_data_status`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_get_error`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_event_timeout`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_ex_data`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_ex_data_X509_STORE_CTX_idx`  |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get_fd`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_finished`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get_handshake_rtt`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_info_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_key_update_type`  |  |  |  | :white_check_mark: |
| `SSL_get_max_early_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_negotiated_client_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_negotiated_server_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_num_tickets`  |  |  |  | :white_check_mark: |
| `SSL_get_options`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_get_peer_cert_chain`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_peer_finished`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get_peer_signature_type_nid`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_get_pending_cipher`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_privatekey`  | :white_check_mark: |  | :white_check_mark: | :white_check_mark: |
| `SSL_get_psk_identity` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_get_psk_identity_hint` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_get_quiet_shutdown`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_rbio`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_read_ahead`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_record_padding_callback_arg`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_recv_max_early_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_rfd`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_rpoll_descriptor`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_security_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_security_level`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_selected_srtp_profile` [^srtp] |  |  |  | :exclamation: [^stub] |
| `SSL_get_server_random`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_get_servername`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_servername_type`  |  |  |  | :white_check_mark: |
| `SSL_get_session`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_shared_ciphers`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_shared_sigalgs`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_shutdown`  | :white_check_mark: | :white_check_mark: |  | :white_check_mark: |
| `SSL_get_sigalgs`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_signature_type_nid`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_srp_N` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_get_srp_g` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_get_srp_userinfo` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_get_srp_username` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_get_srtp_profiles` [^srtp] |  |  |  | :exclamation: [^stub] |
| `SSL_get_ssl_method`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_state`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_get_stream_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_stream_read_error_code`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_stream_read_state`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_stream_type`  |  |  |  | :white_check_mark: |
| `SSL_get_stream_write_error_code`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_stream_write_state`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_value_uint`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_verify_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_verify_depth`  |  |  |  | :white_check_mark: |
| `SSL_get_verify_mode`  |  |  |  | :white_check_mark: |
| `SSL_get_verify_result`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_version`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_wbio`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_get_wfd`  |  |  |  | :exclamation: [^stub] |
| `SSL_get_wpoll_descriptor`  |  |  |  | :exclamation: [^stub] |
| `SSL_group_to_name`  |  |  |  | :white_check_mark: |
| `SSL_handle_events`  |  |  |  | :exclamation: [^stub] |
| `SSL_has_matching_session_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_has_pending`  |  |  |  | :white_check_mark: |
| `SSL_in_before`  |  |  |  | :white_check_mark: |
| `SSL_in_init`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_inject_net_dgram` [^quic] |  |  |  | :exclamation: [^stub] |
| `SSL_is_connection`  |  |  |  | :white_check_mark: |
| `SSL_is_domain`  |  |  |  | :exclamation: [^stub] |
| `SSL_is_dtls`  |  |  |  | :white_check_mark: |
| `SSL_is_init_finished`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_is_listener`  |  |  |  | :exclamation: [^stub] |
| `SSL_is_quic`  |  |  |  | :white_check_mark: |
| `SSL_is_server`  |  |  |  | :white_check_mark: |
| `SSL_is_stream_local`  |  |  |  | :exclamation: [^stub] |
| `SSL_is_tls`  |  |  |  | :white_check_mark: |
| `SSL_key_update`  |  |  |  | :exclamation: [^stub] |
| `SSL_listen`  |  |  |  | :exclamation: [^stub] |
| `SSL_load_client_CA_file`  |  | :white_check_mark: |  | :exclamation: [^stub] |
| `SSL_load_client_CA_file_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_net_read_desired`  |  |  |  | :exclamation: [^stub] |
| `SSL_net_write_desired`  |  |  |  | :exclamation: [^stub] |
| `SSL_new`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_new_domain`  |  |  |  | :exclamation: [^stub] |
| `SSL_new_from_listener`  |  |  |  | :exclamation: [^stub] |
| `SSL_new_listener`  |  |  |  | :exclamation: [^stub] |
| `SSL_new_listener_from`  |  |  |  | :exclamation: [^stub] |
| `SSL_new_session_ticket`  |  |  |  | :exclamation: [^stub] |
| `SSL_new_stream`  |  |  |  | :exclamation: [^stub] |
| `SSL_peek`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_peek_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_pending`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_poll`  |  |  |  | :exclamation: [^stub] |
| `SSL_read`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_read_early_data`  |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_read_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_renegotiate`  |  |  |  | :exclamation: [^stub] |
| `SSL_renegotiate_abbreviated`  |  |  |  | :exclamation: [^stub] |
| `SSL_renegotiate_pending`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_rstate_string`  |  |  |  | :exclamation: [^stub] |
| `SSL_rstate_string_long`  |  |  |  | :exclamation: [^stub] |
| `SSL_select_next_proto`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_sendfile`  |  | :white_check_mark: |  | :exclamation: [^stub] |
| `SSL_session_reused`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set0_CA_list`  |  |  |  | :exclamation: [^stub] |
| `SSL_set0_rbio`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_set0_security_ex_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_set0_tmp_dh_pkey`  |  |  |  | :exclamation: [^stub] |
| `SSL_set0_wbio`  | :white_check_mark: |  |  | :white_check_mark: |
| `SSL_set1_cert_comp_preference`  |  |  |  | :exclamation: [^stub] |
| `SSL_set1_client_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_set1_compressed_cert`  |  |  |  | :exclamation: [^stub] |
| `SSL_set1_host`  |  |  |  | :white_check_mark: |
| `SSL_set1_initial_peer_addr`  |  |  |  | :exclamation: [^stub] |
| `SSL_set1_param`  |  |  |  | :exclamation: [^stub] |
| `SSL_set1_server_cert_type`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_SSL_CTX`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_accept_state`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_allow_early_data_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_alpn_protos`  |  |  | :white_check_mark: | :white_check_mark: |
| `SSL_set_async_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_async_callback_arg`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_bio`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_block_padding`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_block_padding_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_blocking_mode`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_cert_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_cipher_list`  |  |  |  | :white_check_mark: |
| `SSL_set_ciphersuites`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_client_CA_list`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_set_connect_state`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_ct_validation_callback` [^ct] |  |  |  | :exclamation: [^stub] |
| `SSL_set_debug` [^deprecatedin_1_1_0] |  |  |  | :exclamation: [^stub] |
| `SSL_set_default_passwd_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_default_passwd_cb_userdata`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_default_read_buffer_len`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_default_stream_mode`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_ex_data`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_fd` [^sock] | :white_check_mark: | :white_check_mark: |  | :white_check_mark: |
| `SSL_set_generate_session_id`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_hostflags`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_incoming_stream_policy`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_info_callback`  |  |  |  | :white_check_mark: |
| `SSL_set_max_early_data`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_msg_callback`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_not_resumable_session_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_num_tickets`  |  |  |  | :white_check_mark: |
| `SSL_set_options`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_set_post_handshake_auth`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_psk_client_callback` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_set_psk_find_session_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_psk_server_callback` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_set_psk_use_session_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_purpose`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_quic_tls_cbs`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_quic_tls_early_data_enabled`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_quic_tls_transport_params`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_quiet_shutdown`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_read_ahead`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_record_padding_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_record_padding_callback_arg`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_recv_max_early_data`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_rfd` [^sock] |  |  |  | :exclamation: [^stub] |
| `SSL_set_security_callback`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_security_level`  |  |  |  | :white_check_mark: |
| `SSL_set_session`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_set_session_id_context`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_session_secret_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_session_ticket_ext`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_session_ticket_ext_cb`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_shutdown`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_set_srp_server_param` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_set_srp_server_param_pw` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_set_ssl_method`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_tlsext_max_fragment_length`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_tlsext_use_srtp` [^srtp] |  |  |  | :exclamation: [^stub] |
| `SSL_set_tmp_dh_callback` [^deprecatedin_3_0] [^dh] |  |  |  | :exclamation: [^stub] |
| `SSL_set_trust`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_value_uint`  |  |  |  | :exclamation: [^stub] |
| `SSL_set_verify`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_set_verify_depth`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_set_verify_result`  |  |  |  | :white_check_mark: |
| `SSL_set_wfd` [^sock] |  |  |  | :exclamation: [^stub] |
| `SSL_shutdown`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_shutdown_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_srp_server_param_with_username` [^deprecatedin_3_0] [^srp] |  |  |  | :exclamation: [^stub] |
| `SSL_state_string`  |  |  |  | :exclamation: [^stub] |
| `SSL_state_string_long`  |  |  |  | :exclamation: [^stub] |
| `SSL_stateless`  |  |  |  | :exclamation: [^stub] |
| `SSL_stream_conclude`  |  |  |  | :exclamation: [^stub] |
| `SSL_stream_reset`  |  |  |  | :exclamation: [^stub] |
| `SSL_test_functions` [^unit_test] |  |  |  | :exclamation: [^stub] |
| `SSL_trace` [^ssl_trace] |  |  |  | :exclamation: [^stub] |
| `SSL_up_ref`  |  |  |  | :white_check_mark: |
| `SSL_use_PrivateKey`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_use_PrivateKey_ASN1`  |  |  |  | :exclamation: [^stub] |
| `SSL_use_PrivateKey_file`  |  |  |  | :white_check_mark: |
| `SSL_use_RSAPrivateKey` [^deprecatedin_3_0] |  |  |  | :exclamation: [^stub] |
| `SSL_use_RSAPrivateKey_ASN1` [^deprecatedin_3_0] |  |  |  | :exclamation: [^stub] |
| `SSL_use_RSAPrivateKey_file` [^deprecatedin_3_0] |  |  |  | :exclamation: [^stub] |
| `SSL_use_cert_and_key`  |  |  |  | :exclamation: [^stub] |
| `SSL_use_certificate`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_use_certificate_ASN1`  |  |  |  | :exclamation: [^stub] |
| `SSL_use_certificate_chain_file`  |  |  |  | :exclamation: [^stub] |
| `SSL_use_certificate_file`  |  |  |  | :exclamation: [^stub] |
| `SSL_use_psk_identity_hint` [^psk] |  |  |  | :exclamation: [^stub] |
| `SSL_verify_client_post_handshake`  |  |  |  | :exclamation: [^stub] |
| `SSL_version`  |  | :white_check_mark: |  | :white_check_mark: |
| `SSL_waiting_for_async`  |  |  | :white_check_mark: | :exclamation: [^stub] |
| `SSL_want`  |  |  |  | :white_check_mark: |
| `SSL_write`  | :white_check_mark: | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `SSL_write_early_data`  |  | :white_check_mark: | :white_check_mark: | :exclamation: [^stub] |
| `SSL_write_ex`  |  |  |  | :exclamation: [^stub] |
| `SSL_write_ex2`  |  |  |  | :exclamation: [^stub] |
| `SSLv3_client_method` [^deprecatedin_1_1_0] [^ssl3_method] |  |  |  | :exclamation: [^stub] |
| `SSLv3_method` [^deprecatedin_1_1_0] [^ssl3_method] |  |  |  | :exclamation: [^stub] |
| `SSLv3_server_method` [^deprecatedin_1_1_0] [^ssl3_method] |  |  |  | :exclamation: [^stub] |
| `TLS_client_method`  | :white_check_mark: |  | :white_check_mark: | :white_check_mark: |
| `TLS_method`  |  | :white_check_mark: |  | :white_check_mark: |
| `TLS_server_method`  |  |  | :white_check_mark: | :white_check_mark: |
| `TLSv1_1_client_method` [^deprecatedin_1_1_0] [^tls1_1_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_1_method` [^deprecatedin_1_1_0] [^tls1_1_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_1_server_method` [^deprecatedin_1_1_0] [^tls1_1_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_2_client_method` [^deprecatedin_1_1_0] [^tls1_2_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_2_method` [^deprecatedin_1_1_0] [^tls1_2_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_2_server_method` [^deprecatedin_1_1_0] [^tls1_2_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_client_method` [^deprecatedin_1_1_0] [^tls1_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_method` [^deprecatedin_1_1_0] [^tls1_method] |  |  |  | :exclamation: [^stub] |
| `TLSv1_server_method` [^deprecatedin_1_1_0] [^tls1_method] |  |  |  | :exclamation: [^stub] |
| `d2i_SSL_SESSION`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |
| `d2i_SSL_SESSION_ex`  |  |  |  | :exclamation: [^stub] |
| `i2d_SSL_SESSION`  |  | :white_check_mark: | :white_check_mark: | :white_check_mark: |

[^stub]: symbol exists, but just returns an error.
[^deprecatedin_1_1_0]: deprecated in openssl 1.1.0
[^deprecatedin_3_0]: deprecated in openssl 3.0
[^deprecatedin_3_4]: deprecated in openssl 3.4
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
