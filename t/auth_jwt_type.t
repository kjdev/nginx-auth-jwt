use Test::Nginx::Socket 'no_plan';

no_root_location();
no_shuffle();

run_tests();

__DATA__

=== encrypted rsa_oaep_a256gcm
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIn0.oV3hO3IwNIqEY8Sals8Lxm9DXQM2n1FhCpWvP7fr66CA_WHJrYHqH1koh2K2dZKqX3tjfT_BSftbuJhtticDrvhttWl3oE1qQVPIUwes4e-nkDWJx4_ekGj4IrnPOu-83Pj0Ai5asH7xM6wY2BGLMdTPHgVaAeChJj0J6ZDW26pTRgtfNFov48J7u8oZMuJwbUoIlmhT4GGenq1VKUIG0b3yqVKQHEmsejvCXzhrDxjX20typKpVzD9_-aVJ0xxDLA5Z1B_F9kXpM9K4x8S2JkJcIzZTvnW7f9YZIaEF-7PPJr4rogKnAgmj7RhYRRcXwvR-bVdAO4f0uDS7-YhPsw.Z34V4VEnA1gnCAPx.ZQNSqTo6e6KZaFzPfrPIh9ZSWuI6uJISSHXKijUhJ-o-7gJsjoBIvdXLu_4ebN_jKvtKCuW6HMYatpD0B4Lnpar960OmP5gE-ml9kWY0qJq_-qMQszTHzRZ3Etex-uc9uhARFVOyT1UBX1Biq75MtlNlaat1TDi6hPruzLdeooDS-4cYvcYJfEgG.vhVIaQvVGFsTBBoTkuQf7w
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: rsa-oaep
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: rsa-oaep@example.com
--- error_code: 200

=== encrypted rsa_oaep256_a128cbc
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2Iiwia2lkIjoicnNhMSJ9.JgeUDpHfeh6ZJV83EP9Jz0j19hUbM7zm7PqYXb9-xbxLZNnse7JOFiH_DxytCaGhOfo6KrZC6g764-pbywf_yU4BYp9On1zUHWphJz1ZX2keLsmMocFKk6fR1wB85GiAsExpiYWz66HHR3JyakotuXirhDLOgSvztnUi70985QEQABoOJWt2Tmt9lVhM7bghfmJPsRu4kGdRyKa_bnZG0QwPp17pJ0rV9sRaJT5KvMRTJJ44xNoYUdq1XOQZnmXuRYm5CJWMW-Ltdfhb4nuYZTcUxGK97ciUNlmSzntEhpbNnHw-ff1_BGH0nPP6FX0kOHUKb-Nify4l10JOymkamQ.6MeMQtGC6QNNoYQqQDKsGg.OTDaI5sP6BEKNqmfDEAW2CS8_US9hBT5ymALygNxtPoFxFosqds-RAnRnsxvjAEHltMLyPWpyhRTVEQsV_ybd0hVbb6tQXmAauCFZMHc68RWP1CctOMRvXXIH98pkFAmtX4F0yG7sf0XT-OUODiIaW0YgVAuvwn9M2HSmISaOPQhP-PIDMKhBjspz8G_1vsDv5wq3WkNKALjrehhvbKxNg.TU1YtqEn0k_ulBSwCiAY5A
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: rsa-oaep-256
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: rsa-oaep-256@example.com
--- error_code: 200

=== encrypted a256kw_a128cbc
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2Iiwia2lkIjoia3cxIn0.OvGRzQ1uJHy1YCBS4ydQUBeQqH86x_xyFKF7uaQN9zViBEILCW267g.2vE-PRv18i9CX1lPHwJSIw.sOB5CgNM2f3QR1VAzCmrZcdRa8MKKT8B0HCkyHOkL3v_4WvFeatqN1PqxOoqzsJOBdXkZf3H3oJlHeco34ysnjSH7qwv0v50DpAh_OwlhnRDF54sqbFRg54R3UNu-vhmfaqUWxekp0LgcxT-7gwY5yFfrDi6Vub18TYLQn5XJc1blwwfbQlenTkHLLqrE_z5.OP98K_VtaC_McDgzJ-Q_Pg
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: a256kw
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: a256kw@example.com
--- error_code: 200

=== encrypted a256kw_a192gcm
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMTkyR0NNIiwia2lkIjoia3cxIn0.yhZyCXveBdRINkWt-7-Np5wi8VWPzbakr8v3B2JDR-o.sryxu_SbLpr9guBJ.0tqj-0pynsPmajSNGo1NpEzkm5Gw65u3hv8c8Ukt4o5DYtG3MdElD9uqOiMhMxP74-c4tmxPNuCvqHy_9YFgn5FChu7T-ojERvxtkEQCdHXG4YZP9yzGg3q0we5tdWDYMmlCHunTlRwGZPR5NaHsNQOAIBPQhlxPCPv3po_CQmiZ2Q1Ax2yAbddaq4Kg6g.sYpeaxQI3Q6k4hTFHCEX-Q
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: a256kw-192
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: a256kw-192@example.com
--- error_code: 200

=== encrypted dir_a256gcm
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: dir
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: dir@example.com
--- error_code: 200

=== encrypted dir_a256cbc512
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2Q0JDLUhTNTEyIiwia2lkIjoiZGlyMiJ9..k2srmPFNq8DqHyEGE8L5sg.jpwdiTLZF_pnE6bW4fYsI8RUnYHfE7Bfe7OqTNjaJXOwU9v0kjcoFVTPAA09QXuOGE1oXwFkONn20t_LDyQq7M-fTxO270VZ8Q4EMfDeOqFajwNCnQhCxG-_eFH7h7ycxXJ16_jKxPho_oU__gcUeN9vM8ZENrxgMuZRgIgj2GY0Xb6oKD8RPGUCZw60I2RG.KfVRxAx9cSRfj0lLQwt6mB_pwh_CmZMtsfasA3njxs4
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: dir-512
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: dir-512@example.com
--- error_code: 200

=== encrypted a128gcmkw_a128gcm
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJBMTI4R0NNS1ciLCJlbmMiOiJBMTI4R0NNIiwia2lkIjoiZ2sxIiwiaXYiOiJIVE5oV1NIWDRVaTNsdnVOIiwidGFnIjoiNDhxXzdVVEdiMWw0RnA4elRDOEkyQSJ9.m_xxCEhEwG-tfgVF4hj_-w.QYKqMUyCM8dMm3h1.SCw2PkQqpxwRaw8BAwVDq46CJDQ1WJIfNFiSI9-aeFyulfbOxIjws2jhCRGiqS7BYeAF44OVDY0bniHHp6JKqNZftTchwfHuV5nWW-9Hhoo2rbImEfmyOcohkqsoYFhgBnIdBU-m7ExVe9PoYSINvXjwDTPuqBpFBdpmYsoIlsJIFWu1mhgQ3CvZBdw.ZTcnjHmkmivHwwUnyNKBVw
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: a128gcmkw
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: a128gcmkw@example.com
--- error_code: 200

=== encrypted: expired claim
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..cVFlCp5fNoVkk83b.5ilzPr7wH7RRPpIjmJEXDe8vY2lo4FflIryBZbIfs490uKws_iq4qjB4-Y9qgwCmTzq9hkEjHvt5WFMCqb7SwVey-gAQwjkhFBrp3A8xUIKcQtQd9OI5HijHptKSHms7LwlUYujmtuZAt5AlxJubH3uJ5WW5vhA0hBqfxeopnlV23w.2ROJgILyogZIOG9rlybZFw
--- response_headers
X-Jwt-Claim-Iss:
X-Jwt-Claim-Sub:
--- error_code: 401

=== encrypted: unknown kid
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoibm9raWQifQ..sUCRC_uxZoncOtZn.w7CVZ3k9VURF8m_G6ir3eHSry-HIcNJ_1LG9udW5F_4FEEkKDhwiszLy0_-jYTBVzKwGCa2vmswM25Vzpnrh552235jzOWFg7uevNf64aU0y-FYy3vRUa22KzSACvJJRe5gnmfpQA3Qaa2jrvZfCIn2dTrl17QcjFMV9Z6u_qWlw770qskyVoWJYi3BFcXkf.gAI5hLTszPy0hKyre9jKJQ
--- response_headers
X-Jwt-Claim-Iss:
X-Jwt-Claim-Sub:
--- error_code: 401
--- error_log: failed to decrypt jwe token
--- log_level: info

=== encrypted: tampered ciphertext
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRAA.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Iss:
X-Jwt-Claim-Sub:
--- error_code: 401
--- error_log: failed to decrypt jwe token
--- log_level: info

=== encrypted: unsupported alg RSA1_5
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..wUUJ-O6SjIwe3naf.oZSB6YZOYj8cPfxCEamHgA_gzf8NOhPdcFkA6fIe3k9QD8BEFkrcmduBQk87Ac1H1uaaw9jfb8k1Br8yRcd-BzeTNePDWvY6DXfkuV7Gs5L5GKzvtnvfKJQY20rkzamiG0wz6-8aEtY_eWlnxBCOCx_xiq8hyXQY2Uc6ag.tE_f5lFD93kiBqonGbEVjA
--- error_code: 401
--- error_log: failed to decrypt jwe token
--- log_level: info

=== encrypted: zip rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsInppcCI6IkRFRiJ9..VZeiXCKNYAW0YgSV.pKcbtBXGUHsB9n9KqDYzzf-GqvjyOgKbHYhQEWUjkU31blvZCuI_1GqjLIwGGMfk22zDzp8mA6Jd0Pzxw9qU4NRyalHv1pHBifC7MAKiw_zWT6baPQHfzRnowwQY8-G0VFejG8br4QpPaWeQatMoRs5UtJKYxLXRxeUGfA.h4qgVscecZNYmPz_aDPk2g
--- error_code: 401
--- error_log: failed to decrypt jwe token
--- log_level: info

=== encrypted: non-object payload
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..cNZjr8TyFl5FNdaN.SDUUGGKSPo9yNI_DpeU-.Lfwyd4AnsuCv4Q6J6nFmjw
--- error_code: 401
--- error_log: failed to decrypt jwe token
--- log_level: info

=== encrypted: malformed token
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer a.b.c.d
--- error_code: 401
--- error_log: failed to parse jwt token
--- log_level: info

=== encrypted: signed token rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJpc3MiOiJodHRwczovL2p3ZS5pc3N1ZXIuZXhhbXBsZS5jb20iLCJzdWIiOiJuZXN0ZWQtdXNlciIsImF1ZCI6Imp3ZS5hdWRpZW5jZS5leGFtcGxlLmNvbSIsImV4cCI6NDEzMzg2MjAwMCwiZW1haWwiOiJuZXN0ZWQtdXNlckBleGFtcGxlLmNvbSJ9.Njya5FhzI4dmCanYtrBNMCSwp7LBrPt6UiXBUgIvYfE
--- error_code: 401
--- error_log: failed to parse jwt token
--- log_level: info

=== encrypted: public-only key is rejected at load
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_public.jwks;
}
--- must_die
--- error_log: failed to load jwks file

=== encrypted: public-only key reports why it has no usable key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_public.jwks;
}
--- must_die
--- error_log: JWKS produced zero usable keys

=== encrypted: verification-only keys reject the request
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- error_code: 401
--- log_level: info
--- error_log: rejected due to without decryption key

=== encrypted: oct key without alg is reported
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_no_alg.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- error_code: 401
--- error_log: auth_jwt: oct key (kid "noalg1") without "alg"

=== signed: oct signature key without alg is not reported
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- error_code: 401
--- no_error_log
cannot be used for decryption

=== encrypted: jwt_payload
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  add_header X-Jwt-Payload $jwt_payload;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Payload: {"iss":"https://jwe.issuer.example.com","sub":"dir","aud":"jwe.audience.example.com","exp":4133862000,"email":"dir@example.com"}
--- error_code: 200

=== encrypted: jwt_header
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  add_header X-Jwt-Header-Enc $jwt_header_enc;
  add_header X-Jwt-Header-Alg $jwt_header_alg;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Header-Enc: A256GCM
X-Jwt-Header-Alg: dir
--- error_code: 200

=== encrypted: require_claim
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt_require_claim .sub eq dir;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: dir
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: dir@example.com
--- error_code: 200

=== encrypted: require_claim mismatch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt_require_claim .sub eq other;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Iss:
X-Jwt-Claim-Sub:
--- error_code: 401

=== nested
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.bwg43hr_0pzlovPiwms0mWwuUuyBNo6GrBj6oE4VdOrYrLY0adHhH-0_b8SlvKi23HIPYTI0hKpTrEsslMRziHxpSREt5PFq8KWpENkaMPZQvb5lKCRe89K2E2lyc1e8QIBvFm6yNHMWk3dYszutebiYj7dLf3FjwLwkoHsia2MeAmiyzgDM1Rk2A0GDvW46jiNRMZvGV9iwYQBcOTO91g6Sw1ybG6nsKaH0IOqDy01Zd7_WPcypGts7Uz0UPe6ioAC3A-PokGpNwBBKcY71_BKv_M2qgaDfkJCbcrxoEHkXY5sPiNgo1eVBTiQihWPqZ9cIGTOl8xJj9m2ZOsgqYw.NBdorWOsy1vWV7C1.i817OZncQQmFcGywseLVDiaOVRY2nEQwmfZ-Kajg-yhJWeiuh87JKNgk_bQH7s-2oMdPLnR5K-nwgeo4fEqP9ysQhY1Dh5Vqg5xC86pjeEuJLkKJ1a-tj8P7X-OeTBCIA99Bmz4ZRCc9oniaX4T5NY2W2Oe9BZMy3BOaPPk_ObGWWbD5kwRw_TjNQX3pp_70zmwlqadQtvy8Bkq3OBubZI9wvoUmhcejqAu21VljP6mRkeKh0nqULarklBF0ZhrajY3ZSB-rFDjhIHgaL4hQiLJdc9i331hGpAzTLvM-eNUPebk-G8KvxP30YN1U7ycOc41CIuWpuGykT2uSe4fuu3Ir-G2DpI2n8R2pHK6PrvLnHr8H_vkLFRWGKU8aaGs9IrVL.uFhgCuu7naYo3tOpv2tUFA
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: nested-user
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: nested-user@example.com
--- error_code: 200

=== nested: jwt_payload is inner jws
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  add_header X-Jwt-Payload $jwt_payload;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.bwg43hr_0pzlovPiwms0mWwuUuyBNo6GrBj6oE4VdOrYrLY0adHhH-0_b8SlvKi23HIPYTI0hKpTrEsslMRziHxpSREt5PFq8KWpENkaMPZQvb5lKCRe89K2E2lyc1e8QIBvFm6yNHMWk3dYszutebiYj7dLf3FjwLwkoHsia2MeAmiyzgDM1Rk2A0GDvW46jiNRMZvGV9iwYQBcOTO91g6Sw1ybG6nsKaH0IOqDy01Zd7_WPcypGts7Uz0UPe6ioAC3A-PokGpNwBBKcY71_BKv_M2qgaDfkJCbcrxoEHkXY5sPiNgo1eVBTiQihWPqZ9cIGTOl8xJj9m2ZOsgqYw.NBdorWOsy1vWV7C1.i817OZncQQmFcGywseLVDiaOVRY2nEQwmfZ-Kajg-yhJWeiuh87JKNgk_bQH7s-2oMdPLnR5K-nwgeo4fEqP9ysQhY1Dh5Vqg5xC86pjeEuJLkKJ1a-tj8P7X-OeTBCIA99Bmz4ZRCc9oniaX4T5NY2W2Oe9BZMy3BOaPPk_ObGWWbD5kwRw_TjNQX3pp_70zmwlqadQtvy8Bkq3OBubZI9wvoUmhcejqAu21VljP6mRkeKh0nqULarklBF0ZhrajY3ZSB-rFDjhIHgaL4hQiLJdc9i331hGpAzTLvM-eNUPebk-G8KvxP30YN1U7ycOc41CIuWpuGykT2uSe4fuu3Ir-G2DpI2n8R2pHK6PrvLnHr8H_vkLFRWGKU8aaGs9IrVL.uFhgCuu7naYo3tOpv2tUFA
--- response_headers
X-Jwt-Payload: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJpc3MiOiJodHRwczovL2p3ZS5pc3N1ZXIuZXhhbXBsZS5jb20iLCJzdWIiOiJuZXN0ZWQtdXNlciIsImF1ZCI6Imp3ZS5hdWRpZW5jZS5leGFtcGxlLmNvbSIsImV4cCI6NDEzMzg2MjAwMCwiZW1haWwiOiJuZXN0ZWQtdXNlckBleGFtcGxlLmNvbSJ9.Njya5FhzI4dmCanYtrBNMCSwp7LBrPt6UiXBUgIvYfE
--- error_code: 200

=== nested: jwt_header is inner jws header
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  add_header X-Jwt-Header-Alg $jwt_header_alg;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.bwg43hr_0pzlovPiwms0mWwuUuyBNo6GrBj6oE4VdOrYrLY0adHhH-0_b8SlvKi23HIPYTI0hKpTrEsslMRziHxpSREt5PFq8KWpENkaMPZQvb5lKCRe89K2E2lyc1e8QIBvFm6yNHMWk3dYszutebiYj7dLf3FjwLwkoHsia2MeAmiyzgDM1Rk2A0GDvW46jiNRMZvGV9iwYQBcOTO91g6Sw1ybG6nsKaH0IOqDy01Zd7_WPcypGts7Uz0UPe6ioAC3A-PokGpNwBBKcY71_BKv_M2qgaDfkJCbcrxoEHkXY5sPiNgo1eVBTiQihWPqZ9cIGTOl8xJj9m2ZOsgqYw.NBdorWOsy1vWV7C1.i817OZncQQmFcGywseLVDiaOVRY2nEQwmfZ-Kajg-yhJWeiuh87JKNgk_bQH7s-2oMdPLnR5K-nwgeo4fEqP9ysQhY1Dh5Vqg5xC86pjeEuJLkKJ1a-tj8P7X-OeTBCIA99Bmz4ZRCc9oniaX4T5NY2W2Oe9BZMy3BOaPPk_ObGWWbD5kwRw_TjNQX3pp_70zmwlqadQtvy8Bkq3OBubZI9wvoUmhcejqAu21VljP6mRkeKh0nqULarklBF0ZhrajY3ZSB-rFDjhIHgaL4hQiLJdc9i331hGpAzTLvM-eNUPebk-G8KvxP30YN1U7ycOc41CIuWpuGykT2uSe4fuu3Ir-G2DpI2n8R2pHK6PrvLnHr8H_vkLFRWGKU8aaGs9IrVL.uFhgCuu7naYo3tOpv2tUFA
--- response_headers
X-Jwt-Header-Alg: HS256
--- error_code: 200

=== nested: bad inner signature
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.SgMelzjlUE_Lb8q61usvSu0SPZv4ZR62XRZx32_jins8tpK4AdVDsxIHJvnQforiWFrFlEaIa84hmM0oVV6yADOhulG2opwi-V4_jmAWXYQjo2huNAq5kIyTzKK5jUVDTdAmjEKtF4PyeF4n1hh3r-6ympGzvCbKtglp89gh22N6-AtrrA3_AXiF5a3MO3rxkbGy9yeZZC7x-2KqDV5w7GaTBq9fqj-OffweS186cYx-fyXXfQYGBx6BZeakckw6041LAI30YIRqnXT4rZehBGVvyuaTpfbou2DCXkEdJ9H5dx06lEsBTx7tHlaivBm6NIWJJ5E7jA_33GzB-YPhGQ.ohv9_dwoZLI5yUv6.UKCh0rnRZwGx9KEQeBPlDXVAq1Ip5n_Am08fu8gsBgreechS1DwaICHbv2jbpuQXttrwAR1vw72YkObc9i9D7BDHhFnCRhDGf-AzrUvwTsJdi5Kgv6jA3fAxTVkUyJiixNk2FJapd77a9AsYi8lVJPAu2QtaUL4P5j-I_7duz9vy7Ek-80H3agW6UOn9_zQvw32fN9xNdnnLz9efXbDA65SdgEDUHMDDDbTURr_HeaqLDyxJ-Tggbu9eBrF3rx_oU_juHLRtfpmNAEgmGpATPBvc1YBEGgnnTSdQ1JQjQlp5GoUgm5-1V-JILzOBUK3KDv6jCH2iwj4NGM9WLlKS52ToXlskxG1R-HzBt1tyg_rZ5W2hdc2SCUwKCfscM6LdAdu9.POSvu7_1XsvzFwacZG1c-w
--- response_headers
X-Jwt-Claim-Iss:
X-Jwt-Claim-Sub:
--- error_code: 401
--- error_log: signature validate failure
--- log_level: info

=== nested: validate_sig off ignores inner signature
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  auth_jwt_validate_sig off;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.SgMelzjlUE_Lb8q61usvSu0SPZv4ZR62XRZx32_jins8tpK4AdVDsxIHJvnQforiWFrFlEaIa84hmM0oVV6yADOhulG2opwi-V4_jmAWXYQjo2huNAq5kIyTzKK5jUVDTdAmjEKtF4PyeF4n1hh3r-6ympGzvCbKtglp89gh22N6-AtrrA3_AXiF5a3MO3rxkbGy9yeZZC7x-2KqDV5w7GaTBq9fqj-OffweS186cYx-fyXXfQYGBx6BZeakckw6041LAI30YIRqnXT4rZehBGVvyuaTpfbou2DCXkEdJ9H5dx06lEsBTx7tHlaivBm6NIWJJ5E7jA_33GzB-YPhGQ.ohv9_dwoZLI5yUv6.UKCh0rnRZwGx9KEQeBPlDXVAq1Ip5n_Am08fu8gsBgreechS1DwaICHbv2jbpuQXttrwAR1vw72YkObc9i9D7BDHhFnCRhDGf-AzrUvwTsJdi5Kgv6jA3fAxTVkUyJiixNk2FJapd77a9AsYi8lVJPAu2QtaUL4P5j-I_7duz9vy7Ek-80H3agW6UOn9_zQvw32fN9xNdnnLz9efXbDA65SdgEDUHMDDDbTURr_HeaqLDyxJ-Tggbu9eBrF3rx_oU_juHLRtfpmNAEgmGpATPBvc1YBEGgnnTSdQ1JQjQlp5GoUgm5-1V-JILzOBUK3KDv6jCH2iwj4NGM9WLlKS52ToXlskxG1R-HzBt1tyg_rZ5W2hdc2SCUwKCfscM6LdAdu9.POSvu7_1XsvzFwacZG1c-w
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: nested-user
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: nested-user@example.com
--- error_code: 200

=== nested: inner is not a jws
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..P2hgPHlMXfAr1F97.59lQ9uCg5Ofn.WzXis-ExxCM6-xgb4qZRAQ
--- error_code: 401
--- error_log: the nested payload is not a JWT
--- log_level: info

=== nested: encrypted-only token without sig key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- error_code: 401

=== nested: no verification key for inner
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.bwg43hr_0pzlovPiwms0mWwuUuyBNo6GrBj6oE4VdOrYrLY0adHhH-0_b8SlvKi23HIPYTI0hKpTrEsslMRziHxpSREt5PFq8KWpENkaMPZQvb5lKCRe89K2E2lyc1e8QIBvFm6yNHMWk3dYszutebiYj7dLf3FjwLwkoHsia2MeAmiyzgDM1Rk2A0GDvW46jiNRMZvGV9iwYQBcOTO91g6Sw1ybG6nsKaH0IOqDy01Zd7_WPcypGts7Uz0UPe6ioAC3A-PokGpNwBBKcY71_BKv_M2qgaDfkJCbcrxoEHkXY5sPiNgo1eVBTiQihWPqZ9cIGTOl8xJj9m2ZOsgqYw.NBdorWOsy1vWV7C1.i817OZncQQmFcGywseLVDiaOVRY2nEQwmfZ-Kajg-yhJWeiuh87JKNgk_bQH7s-2oMdPLnR5K-nwgeo4fEqP9ysQhY1Dh5Vqg5xC86pjeEuJLkKJ1a-tj8P7X-OeTBCIA99Bmz4ZRCc9oniaX4T5NY2W2Oe9BZMy3BOaPPk_ObGWWbD5kwRw_TjNQX3pp_70zmwlqadQtvy8Bkq3OBubZI9wvoUmhcejqAu21VljP6mRkeKh0nqULarklBF0ZhrajY3ZSB-rFDjhIHgaL4hQiLJdc9i331hGpAzTLvM-eNUPebk-G8KvxP30YN1U7ycOc41CIuWpuGykT2uSe4fuu3Ir-G2DpI2n8R2pHK6PrvLnHr8H_vkLFRWGKU8aaGs9IrVL.uFhgCuu7naYo3tOpv2tUFA
--- response_headers
X-Jwt-Claim-Iss:
X-Jwt-Claim-Sub:
--- error_code: 401

=== signed token on signed location
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJpc3MiOiJodHRwczovL2p3ZS5pc3N1ZXIuZXhhbXBsZS5jb20iLCJzdWIiOiJuZXN0ZWQtdXNlciIsImF1ZCI6Imp3ZS5hdWRpZW5jZS5leGFtcGxlLmNvbSIsImV4cCI6NDEzMzg2MjAwMCwiZW1haWwiOiJuZXN0ZWQtdXNlckBleGFtcGxlLmNvbSJ9.Njya5FhzI4dmCanYtrBNMCSwp7LBrPt6UiXBUgIvYfE
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: nested-user
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: nested-user@example.com
--- error_code: 200

=== jwe token on signed location
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Iss:
X-Jwt-Claim-Sub:
--- error_code: 401

=== jwt_payload empty for signed
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  add_header X-Jwt-Payload "[$jwt_payload]";
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJpc3MiOiJodHRwczovL2p3ZS5pc3N1ZXIuZXhhbXBsZS5jb20iLCJzdWIiOiJuZXN0ZWQtdXNlciIsImF1ZCI6Imp3ZS5hdWRpZW5jZS5leGFtcGxlLmNvbSIsImV4cCI6NDEzMzg2MjAwMCwiZW1haWwiOiJuZXN0ZWQtdXNlckBleGFtcGxlLmNvbSJ9.Njya5FhzI4dmCanYtrBNMCSwp7LBrPt6UiXBUgIvYfE
--- response_headers
X-Jwt-Payload: []
--- error_code: 200

=== auth_jwt_type: invalid value
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type bogus;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- must_die
--- error_log: invalid value "bogus"

=== auth_jwt_type encrypted without key rejects the request
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- error_code: 401
--- log_level: info
--- error_log: rejected due to without decryption key

=== redirect: bad signature is not accepted by an encrypted error_page location
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location /a {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  error_page 401 = /b;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /b {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /a
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJzdWIiOiJuZXN0ZWQtdXNlciIsImV4cCI6NDEzMzg2MjAwMH0.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
--- error_code: 401

=== redirect: verified signed token does not pass an encrypted location
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location /a {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  try_files /nonexistent /b;
}
location /b {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /a
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJzdWIiOiJuZXN0ZWQtdXNlciIsImV4cCI6NDEzMzg2MjAwMH0.NMK7YN9d3BTCb9lza-z_KY_rKDR97dpBZt7dQjUMahI
--- error_code: 401

=== redirect: encrypted error_page location accepts its own token
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location /a {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  error_page 401 = /b;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /b {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /a
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Sub: dir
--- error_code: 200

=== redirect: later redirect reads the claims of the newest context
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location /a {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  error_page 401 = /b;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /b {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  try_files /nonexistent /c;
}
location /c {
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /a
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Sub: dir
--- error_code: 200

=== encrypted: jwt_payload replaces CR and LF
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  add_header X-Jwt-Payload $jwt_payload;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..h3_DAHdrlvm9Nu9P.6jK9zIewbMIGqJSfS0KYtHL11hCb47HH3y-zJAmzI6pHIVin2Or8TEmXu1iWehvZ1n9kJYJlHEFyVZWFUUrZAhMDxn8i1mQk7w.TNyzF_30dLIEKDz6MMdOxw
--- response_headers
X-Jwt-Payload: {"iss":"https://jwe.issuer.example.com",  "sub":"crlf", "exp":4133862000}
X-Jwt-Claim-Sub: crlf
--- error_code: 200

=== nested: inner jws with trailing header text is rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  add_header X-Jwt-Payload $jwt_payload;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.SoHKhJkMN2-gZyIF86J-fswZXerOqO77A6AX-bYmMAjoaVlpjhYyTtFlxrVqyIyu9S5OvqJryBjjZWWwDht-QbmATiFg4Am4S_j5aFqerDEejkfN3eRn9lETn8Py6HHattAv1KvjeEhp6w11Sy9hEeiGp4hB8FZEMK4G4SeB7T1SBShJpJrWNeGUlUmncwI-gPMgo5VQunMttxiJLozSV1Psl-qVkGbS3VVJWRk6kEJgkopxDf5EjpeGSPHzjktBhUhSIXc7IGa3LH1G3TghRfjUPWOWlLTwmDhpZsbpDIuK1Ts03M0iD8EVGqEMzVot_g9KGL3qAModOlRyBHRGBg.mtPYZvZx3GLk1yzX.1z2mGiEoZsBpJUxKPcWd3uDoizFEEE1HO_awFYqVcGrKpQ0X3023KecovXLyuCFo1X--XjoUY--LwG5VQNL_SWtmAXYKu_i7Zgk929DvEluFrZ5jS5U2hbEtlhPGUB3BC-8NuHNK7wJNR5zuqnpVbFKrpZ7Q4QmCMZMWaDkZh2OFAQ1NXnhmzu8R73opIFoi7Iqzj0dTU73b6azdgPlP3r4mdA.SenWv-Ztxf-zesI08c4Omw
--- response_headers
X-Admin:
--- error_code: 401
--- error_log: the nested payload is not a JWT

=== encrypted: token without five segments is rejected before key loading
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  add_header X-Jwt-Payload $jwt_payload;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer a.b.c.d.e.f
--- error_code: 401
--- error_log: failed to parse jwt token
--- no_error_log
failed to decrypt jwe token

=== encrypted: auth_jwt_type at server level with keys in location
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_type encrypted;
location / {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200

=== signed: claim and header variables replace CR and LF
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
auth_jwt_claim_set $my_sub sub;
auth_jwt_header_set $my_h h;
--- config
location / {
  auth_jwt "";
  auth_jwt_type signed;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  add_header X-Header $jwt_header_h;
  add_header X-Claim-Set $my_sub;
  add_header X-Header-Set $my_h;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEiLCJoIjoiY1xyXG5kIn0.eyJzdWIiOiJhXHJcbmIiLCJleHAiOjQxMzM4NjIwMDB9.fqDzrQp3LreZFtIILN0igI19P8tVvkEUyVoJTyShR9I
--- response_headers
X-Jwt-Claim-Sub: a  b
X-Header: c  d
X-Claim-Set: a  b
X-Header-Set: c  d
--- error_code: 200

=== encrypted: claim and header variables replace CR and LF
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
auth_jwt_claim_set $my_sub sub;
auth_jwt_header_set $my_h h;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  add_header X-Header $jwt_header_h;
  add_header X-Claim-Set $my_sub;
  add_header X-Header-Set $my_h;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImgiOiJjXHJcbmQifQ..2HjDIvONo5vB1Xed.nDSVPYQdVYYAsydxAgi0Xzb1_0UG7Jy5WciKE1eXUI53.5RYdn70D0fJzgM7ruvHVrw
--- response_headers
X-Jwt-Claim-Sub: a  b
X-Header: c  d
X-Claim-Set: a  b
X-Header-Set: c  d
--- error_code: 200

=== encrypted: claim value is hidden in the requirement log
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt_require_claim .sub eq other;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..qPskVuxJej5BRARj.n4HkZVphtuj6rhMvW59UXpyYyzFoOSi1WW7KYrKtN3tI3aADgDeiTQDJOA.wx1f6RFvl3WdLo_B1a7V9Q
--- error_code: 401
--- log_level: info
--- error_log: "(hidden)" is not "eq"
--- no_error_log
secret-sub-value

=== encrypted: revoked sub is rejected and not logged
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_DATA_DIR/jwe/revocation_sub.json;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..I_4H9ZfJwU8ajqBO.41Jm3Y6TkXzBnWsQst7BSg-2GjKZoOl0WNgG6a1jJbzYxCVEYumdOLNwRQ.pTs6woR6R1tW6Jwu4m6npw
--- error_code: 401
--- log_level: info
--- error_log: sub="(hidden)"
--- no_error_log
secret-sub-value
secret-reason

=== nested: revoked sub is rejected and not logged
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_DATA_DIR/jwe/revocation_sub.json;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..fte-Mxz3zAAmJtpr.w2-2a-U9jkmCCE7C6f58dFsJ704cFFVHc5uzvymAI4rHzrWUcvry5eeFokYVvGp-4kNT268WXVGsq1196wJpGITutOx2MGP4FZe0rI6k9OSeNICRtShNALO9xejyBLqhosi-Tz9Mv-qRq2PDy1LJGG7HNrmIZdRVwthBNvyaxDfkwIGUA4NtTFi4jVyZpsHdt3EUJObE1qiYQ5lycw.pamX5kCJUOPt5meBdHUOKg
--- error_code: 401
--- log_level: info
--- error_log: sub="(hidden)"
--- no_error_log
secret-sub-value
secret-reason

=== encrypted: revoked kid is rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt_revocation_list_kid $TEST_NGINX_DATA_DIR/jwe/revocation_kid.json;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- error_code: 401
--- log_level: info
--- error_log: rejected due to kid in revocation list

=== encrypted: expired token does not log exp
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..zAUNLLekagwTgmCs.o2iC-aJ_6nNP2zKE_3nFocDqKu0oPxJmzXGFug.mWGxP7xMJ7GA04eQgLr_xg
--- error_code: 401
--- log_level: info
--- error_log: rejected due to token expired
--- no_error_log
exp=1000000000

=== redirect: token of one location is verified again by another
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location /a {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  try_files /nonexistent /b;
}
location /b {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_other_sig.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /a
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJzdWIiOiJwbGFpbi11c2VyIiwiZXhwIjo0MTMzODYyMDAwfQ.ZSsVSHerEt_J17jyvBo3NEVr0rrFGgdNSHu2jHCYx8s
--- error_code: 401

=== redirect: parse failure does not turn into decryption
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location /a {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  error_page 401 = /b;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /b {
  auth_jwt "";
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /a
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub:
--- error_code: 401
--- no_error_log
failed to decrypt

=== encrypted: rejection reason of a decryption key is logged
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  set $keyfile $TEST_NGINX_DATA_DIR/jwe/jwe_bad_rsa.jwks;
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $keyfile;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..BYJ_GCS6flHxRBJ7.mKlQE_kn5bWmTWpCGfC_aj-xMrOf--9PiXHhmq1jvyj-U2_DVYx2UWd3wr3zLq_El72H3Fsx_tZmnyBedPu6iABbj36R1ArCHJdWzk-DQIXmIFXITE43kFP4TEI1y3eqNdLatdUd6LYCLNL2rUh1PSBvXNVzsYBYx5hfow29pXhaGq4lXqo7f48toOmFH0YghTFegdo.Ux9w44YZBwApukAXZKgUFg
--- error_code: 401
--- log_level: info
--- error_log: RSA jwk has no private exponent

=== signed: request-time key file does not load decryption keys
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  set $keyfile $TEST_NGINX_DATA_DIR/jwe/jwe_sig_no_alg.jwks;
  auth_jwt "";
  auth_jwt_type signed;
  auth_jwt_key_file $keyfile;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InNpZzEifQ.eyJzdWIiOiJwbGFpbi11c2VyIiwiZXhwIjo0MTMzODYyMDAwfQ.ZSsVSHerEt_J17jyvBo3NEVr0rrFGgdNSHu2jHCYx8s
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200
--- no_error_log
without "alg"

=== encrypted: key file with variables
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  set $keyfile $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $keyfile;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200

=== nested: verification and decryption keys in separate files
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..l9LJyVMcJSWh0yij.PInxFrWfRAdmpuPXuj8Qm5BRtDeAb9qe4YZ8hAhiK956NG2kLU3uz9siVbgpiNrtUtNMyC8GpsppXuapYLz4jomT9pk_LoKXWt3-VPzfrTqIvS0Gg8jDiM-7Ui04W158zwrANuWIhFEU4x6iXdgBngcuN3GCHONVaWZnCcP6ShxPRkSKbrHMnzKoiBGk7HveMZV7yCA.QlwFCVgnizdjPNtzco9b6A
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200

=== encrypted: multiple decryption keysets
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_other_sig.jwks;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200

=== encrypted: key request
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwe.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200

=== encrypted: cached key request
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /jwe.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwe.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200

=== encrypted: key request with a variable uri
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request $jwks;
  set $jwks /jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwe.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200

=== signed: a public encryption key is not reported as a rejected decryption key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig_public_enc.jwks;
}
--- request
GET /
--- log_level: info
--- no_error_log
JWKS produced zero usable keys
--- error_code: 200

=== encrypted: cached key request does not report a missing verification key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /jwe.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwe.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200
--- log_level: info
--- no_error_log
JWKS produced zero usable keys

=== encrypted: loading a decryption-only key file does not report a missing verification key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..8oT9UxybKWn2lWoL.RTeC4F6YxoVPVFwRdJa8EF7RfIFSMD33ljFyXK_6jrb4HVSgNMHcogwZ5MaZkRR6nF0M8XNd2VB9eIDgL3u6tLLlUJSQJEEHesL-WHZf-iJfw7ZA0AsHcJwr9AgJAVe8HNmT2ejAy5qb5YbvzLVr4lfirT4ft4cGoZ5dWomHRx8.aXZFmc9ebVkejav1Z6bubg
--- response_headers
X-Jwt-Claim-Iss: https://jwe.issuer.example.com
X-Jwt-Claim-Sub: dir
X-Jwt-Claim-Aud: jwe.audience.example.com
X-Jwt-Claim-Email: dir@example.com
--- error_code: 200
--- no_error_log
JWKS produced zero usable keys

=== encrypted: keys without "use" but with a JWE "alg" do not report a missing verification key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_alg_no_use.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200
--- no_error_log
JWKS produced zero usable keys

=== encrypted: keys limited by "key_ops" do not report a missing verification key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_key_ops_no_use.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- response_headers
X-Jwt-Claim-Sub: plain-user
--- error_code: 200
--- no_error_log
JWKS produced zero usable keys

=== signed: a private key with a signature "alg" is not reported as a rejected decryption key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_sig_private_alg.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- no_error_log
JWKS produced zero usable keys
--- error_code: 200

=== signed: a key request without verification keys is reported
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- request
GET /
--- error_log
JWKS produced zero usable keys
--- error_code: 401

=== encrypted: keyval keys cannot decrypt
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/keys.json keyval;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- error_code: 401
--- log_level: info
--- error_log: rejected due to without decryption key

=== nested: alg header requirement does not accept an unsigned inner token
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_require_header alg !eq HS256;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.PvO9zZ6cfV2fBrHPcGadproKaD_SvYMLc84jwIIzeCt9D35oDwtGK4OGjd1RE462NmDluomDnDn1L-lpfZh8_HeHca9mXatVqc9v0eq822Y7xtg88TTwoEMsfqjEfAiZTadEiK0mhn_yYMSIZ0K-zF5Zmgn_WEmpoC1gx4hjsp0kSo9s6lbyaux0n_RzM0cXYCoUsoZ_l9vkjIn1d70nClo_ymNYDveW9AkgR0AUrwM1sQGbGejNw2agDDL932wj3TmubIylbUvXAIASSv8_d1ONcYfL8HgFWlo2uzpzQinz4jUUUHaGn_EarRpL5WMFmINjQzAGv2aNkqgYDu7NNQ.sJnRCEsoyXmxYULJ.4jMkRy-f4h08t1aNfmrOrpkyF196v1g6b8SRyS6ArftP9Hg69Tn6uLxowvnKnrYeufvpTrV3mmJZWWSSXAcyAeiLSGNUJzEtnLoU-47czyPU4biAq1-Axz3CBeukja5HNKPT6rIub6czzqsXp9a2OVspIRrCgfGmdY9WHgLh-uHhvf2N7t0Kkm_yehM4PbLAEbqtoyQ0Bc4cLl4DLTCcjxwypimkq7f5Z_0MIGTk3hALKkCwxir5tQ.ZTOLPsI1n39-7YTSGQqKdQ
--- response_headers
X-Jwt-Claim-Sub:
--- error_code: 401
--- error_log: rejected due to none algorithm

=== nested: alg header requirement does not accept an unsigned inner token without signature validation
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_validate_sig off;
  auth_jwt_require_header alg !eq HS256;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIiwiY3R5IjoiSldUIn0.PvO9zZ6cfV2fBrHPcGadproKaD_SvYMLc84jwIIzeCt9D35oDwtGK4OGjd1RE462NmDluomDnDn1L-lpfZh8_HeHca9mXatVqc9v0eq822Y7xtg88TTwoEMsfqjEfAiZTadEiK0mhn_yYMSIZ0K-zF5Zmgn_WEmpoC1gx4hjsp0kSo9s6lbyaux0n_RzM0cXYCoUsoZ_l9vkjIn1d70nClo_ymNYDveW9AkgR0AUrwM1sQGbGejNw2agDDL932wj3TmubIylbUvXAIASSv8_d1ONcYfL8HgFWlo2uzpzQinz4jUUUHaGn_EarRpL5WMFmINjQzAGv2aNkqgYDu7NNQ.sJnRCEsoyXmxYULJ.4jMkRy-f4h08t1aNfmrOrpkyF196v1g6b8SRyS6ArftP9Hg69Tn6uLxowvnKnrYeufvpTrV3mmJZWWSSXAcyAeiLSGNUJzEtnLoU-47czyPU4biAq1-Axz3CBeukja5HNKPT6rIub6czzqsXp9a2OVspIRrCgfGmdY9WHgLh-uHhvf2N7t0Kkm_yehM4PbLAEbqtoyQ0Bc4cLl4DLTCcjxwypimkq7f5Z_0MIGTk3hALKkCwxir5tQ.ZTOLPsI1n39-7YTSGQqKdQ
--- response_headers
X-Jwt-Claim-Sub:
--- error_code: 401
--- error_log: rejected due to none algorithm

=== nested: validate_sig off is accepted with a warning
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_validate_sig off;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- error_code: 200
--- error_log: does not verify the signature of the inner token

=== limit_except: auth_jwt_type applies only to the limited methods
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  limit_except GET {
    auth_jwt "";
    auth_jwt_type encrypted;
    auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  }
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
--- request eval
[
  "GET /",
  "POST /",
  "POST /"
]
--- more_headers eval
[
  "",
  "",
  "Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg"
]
--- error_code eval
[
  200,
  401,
  200
]
