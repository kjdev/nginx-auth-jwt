use Test::Nginx::Socket 'no_plan';

no_root_location();
no_shuffle();

run_tests();

__DATA__

=== test: operator in returns 200 with array
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwks.json;
location / {
  set $expected_name '["John Doe", "John Doe2" , "John Doe3"]';
  auth_jwt "" token=$require_claim_jwt;
  auth_jwt_require_claim name in $expected_name;
}
--- request
    GET /
--- error_code: 200

=== test: operator in returns 401 with not in array
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwks.json;
location / {
  set $expected_name '["John Doe5", "John Doe2" , "John Doe3"]';
  auth_jwt "" token=$require_claim_jwt;
  auth_jwt_require_claim name in $expected_name;
}
--- request
    GET /
--- error_code: 401
--- error_log
auth_jwt: rejected due to name claim requirement: ""John Doe"" is not "in" "["John Doe5", "John Doe2" , "John Doe3"]"


=== test: operator in returns 401 with not array expected value
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwks.json;
location / {
  set $expected_name '"just string"';
  auth_jwt "" token=$require_claim_jwt;
  auth_jwt_require_claim name in $expected_name;
}
--- request
    GET /
--- error_code: 401
--- error_log
auth_jwt: rejected due to name claim requirement: ""John Doe"" is not "in" ""just string""

=== test: operator in with an object key containing NUL is rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwks.json;
location / {
  set $expected_keys '{"John\\u0000Doe": 1}';
  auth_jwt "" token=$require_claim_jwt;
  auth_jwt_require_claim name in $expected_keys;
}
--- request
    GET /
--- error_code: 401
--- error_log
auth_jwt: failed to json load claim requirement: name

=== test: operator in rejects a token whose claim contains NUL
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
location / {
  set $nul_jwt "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiIsImtpZCI6InRlc3QxIn0.eyJleHAiOjQxMzM4NjIwMDAsIm51bGtleSI6ImFcdTAwMDBiIn0.NccCzA8gR3lYK9LS2NT4Dlx8dsH-YDWYKNy1aqEIy8g";
  set $expected_keys '{"a": 1}';
  auth_jwt "" token=$nul_jwt;
  auth_jwt_require_claim nulkey in $expected_keys;
}
--- request
    GET /
--- error_code: 401
--- error_log
auth_jwt: failed to parse jwt token
