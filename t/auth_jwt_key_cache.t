BEGIN { $ENV{TEST_NGINX_FORCE_RESTART_ON_TEST} = 0; }

# Subrequest counting relies on debug logs, which non-debug builds
# (e.g. the Alpine package) do not emit.
my $has_debug;
BEGIN {
    my $nginx = $ENV{TEST_NGINX_BINARY} || 'nginx';
    $has_debug = (`$nginx -V 2>&1` =~ /--with-debug/) ? 1 : 0;
    $::no_threads = (`$nginx -V 2>&1` =~ /--with-threads/) ? 0 : 1;
}

use Test::Nginx::Socket $has_debug
    ? ('no_plan')
    : (skip_all => 'nginx built without --with-debug');

no_root_location();
no_shuffle();

run_tests();

__DATA__

=== no cache: first request fetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== no cache: second request fetches again
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== ttl: first request fetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== ttl: second request uses cache
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== ttl: third request uses cache
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== expiry: first request fetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 1s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== expiry: request after ttl fetches again
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 1s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== variable url: first request fetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
set $key_request1 /test1.jwks;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request $key_request1;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== variable url: second request fetches again
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
set $key_request1 /test1.jwks;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request $key_request1;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== unknown kid without refresh_on_miss: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== unknown kid without refresh_on_miss: no refetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== refresh_on_miss: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== refresh_on_miss: unknown kid refetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== refresh_on_miss: throttled within 1s
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== refresh_on_miss: known kid does not refetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== refresh_on_miss: unknown kid refetches after interval
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /test1.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== key rotation: warm up with key A
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /rot.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rot.jwks {
  internal;
  root html;
}
--- user_files eval
[["rot.jwks", do { local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test1.jwks"; <> }]]
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rot.jwks?\"\n"

=== key rotation: token signed by key B is accepted by the refreshing request
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /rot.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rot.jwks {
  internal;
  root html;
}
--- init
# the server is not restarted between blocks with the same configuration, so
# user_files would not be rewritten: swap the endpoint's keys here instead
{
    local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test2.jwks";
    my $keys = <>;
    open my $fh, '>', "$Test::Nginx::Util::HtmlDir/rot.jwks" or die $!;
    print $fh $keys;
    close $fh;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rot.jwks?\"\nhttp subrequest \"/rot.jwks?\"\n"

=== shared key request: long cache duration location fills the cache
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /test1.jwks;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /a {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /b {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_cache 1s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /a
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== shared key request: short cache duration location does not reuse expired keys
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /test1.jwks;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /a {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /b {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_cache 1s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /b
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\nhttp subrequest \"/test1.jwks?\"\n"

=== inherited from server: first request fetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_cache 10s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== inherited from server: second request uses cache
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_cache 10s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /test1.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/test1.jwks?\"\n"

=== failed refresh: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_sw;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_sw {
  internal;
  if ($http_x_mode = bad) { return 500 '{"keys":[{"kty":"oct","use":"sig","kid":"test2","k":"dGVzdDIuc2VjcmV0","alg":"HS384"}]}'; }
  if ($http_x_mode = empty) { return 200 '{"keys":[]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_sw?\"\n"

=== failed refresh: non-200 response keeps cached keys
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_sw;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_sw {
  internal;
  if ($http_x_mode = bad) { return 500 '{"keys":[{"kty":"oct","use":"sig","kid":"test2","k":"dGVzdDIuc2VjcmV0","alg":"HS384"}]}'; }
  if ($http_x_mode = empty) { return 200 '{"keys":[]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- more_headers
X-Mode: bad
--- wait: 1.2
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_sw?\"\nhttp subrequest \"/jwks_sw?\"\n"

=== failed refresh: cached keys still used
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_sw;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_sw {
  internal;
  if ($http_x_mode = bad) { return 500 '{"keys":[{"kty":"oct","use":"sig","kid":"test2","k":"dGVzdDIuc2VjcmV0","alg":"HS384"}]}'; }
  if ($http_x_mode = empty) { return 200 '{"keys":[]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_sw?\"\nhttp subrequest \"/jwks_sw?\"\n"

=== failed refresh: empty keys keep cached keys
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_sw;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_sw {
  internal;
  if ($http_x_mode = bad) { return 500 '{"keys":[{"kty":"oct","use":"sig","kid":"test2","k":"dGVzdDIuc2VjcmV0","alg":"HS384"}]}'; }
  if ($http_x_mode = empty) { return 200 '{"keys":[]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- more_headers
X-Mode: empty
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_sw?\"\nhttp subrequest \"/jwks_sw?\"\nhttp subrequest \"/jwks_sw?\"\n"

=== failed refresh: cached keys still used after empty
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_sw;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_sw {
  internal;
  if ($http_x_mode = bad) { return 500 '{"keys":[{"kty":"oct","use":"sig","kid":"test2","k":"dGVzdDIuc2VjcmV0","alg":"HS384"}]}'; }
  if ($http_x_mode = empty) { return 200 '{"keys":[]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_sw?\"\nhttp subrequest \"/jwks_sw?\"\nhttp subrequest \"/jwks_sw?\"\n"

=== uncached same kid: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test2_decoy.jwks;
  auth_jwt_key_request /rot2.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rot2.jwks {
  internal;
  root html;
}
--- init
{
    local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test1.jwks";
    my $keys = <>;
    open my $fh, '>', "$Test::Nginx::Util::HtmlDir/rot2.jwks" or die $!;
    print $fh $keys;
    close $fh;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rot2.jwks?\"\n"

=== uncached same kid: uncached key with the same kid does not suppress refresh
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test2_decoy.jwks;
  auth_jwt_key_request /rot2.jwks;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rot2.jwks {
  internal;
  root html;
}
--- init
{
    local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test2.jwks";
    my $keys = <>;
    open my $fh, '>', "$Test::Nginx::Util::HtmlDir/rot2.jwks" or die $!;
    print $fh $keys;
    close $fh;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rot2.jwks?\"\nhttp subrequest \"/rot2.jwks?\"\n"

=== bare 404 source: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
set $missing_url /missing;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /rot3.jwks;
  auth_jwt_key_request $missing_url;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rot3.jwks {
  internal;
  root html;
}
location = /missing {
  internal;
  return 404;
}
--- init
{
    local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test1.jwks";
    my $keys = <>;
    open my $fh, '>', "$Test::Nginx::Util::HtmlDir/rot3.jwks" or die $!;
    print $fh $keys;
    close $fh;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.5
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rot3.jwks?\"\nhttp subrequest \"/missing?\"\n"

=== bare 404 source: refresh waits for the rotated key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
set $missing_url /missing;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /rot3.jwks;
  auth_jwt_key_request $missing_url;
  auth_jwt_key_cache 10s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rot3.jwks {
  internal;
  root html;
}
location = /missing {
  internal;
  return 404;
}
--- init
{
    local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test2.jwks";
    my $keys = <>;
    open my $fh, '>', "$Test::Nginx::Util::HtmlDir/rot3.jwks" or die $!;
    print $fh $keys;
    close $fh;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rot3.jwks?\"\nhttp subrequest \"/missing?\"\nhttp subrequest \"/missing?\"\nhttp subrequest \"/rot3.jwks?\"\n"

=== bare 404 source: error_page fallback supplies the key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /primary.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /primary.jwks {
  internal;
  error_page 404 = /backup.jwks;
  return 404;
}
location = /backup.jwks {
  internal;
  root html;
}
--- init
{
    local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test1.jwks";
    my $keys = <>;
    open my $fh, '>', "$Test::Nginx::Util::HtmlDir/backup.jwks" or die $!;
    print $fh $keys;
    close $fh;
}
--- request
GET /
--- error_code: 200

=== bare 404 source: error_page fallback without cache supplies the key
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /primary.jwks;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /primary.jwks {
  internal;
  error_page 404 = /backup.jwks;
  return 404;
}
location = /backup.jwks {
  internal;
  root html;
}
--- init
{
    local (@ARGV, $/) = "$ENV{TEST_NGINX_DATA_DIR}/test1.jwks";
    my $keys = <>;
    open my $fh, '>', "$Test::Nginx::Util::HtmlDir/backup.jwks" or die $!;
    print $fh $keys;
    close $fh;
}
--- request
GET /
--- error_code: 200

=== bare 404 source: no fallback rejects the token
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /primary.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /primary.jwks {
  internal;
  return 404;
}
--- request
GET /
--- error_code: 401

=== threaded file read: keys are loaded and cached
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_request /threads.jwks;
  auth_jwt_key_cache 10s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
set $data_dir $TEST_NGINX_DATA_DIR;
location = /threads.jwks {
  internal;
  aio threads;
  rewrite ^ /test1.jwks break;
  root $data_dir;
}
--- log_level: debug
--- skip_eval: 2: $::no_threads
--- request eval
["GET /", "GET /"]
--- error_code eval
[200, 200]

=== response without a needed kind of key: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_enc;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_enc {
  internal;
  if ($http_x_mode = enc) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"e1","alg":"dir","k":"qgGQviSZqg5DCoH3WbEmaQ6iBRIoOevTyYqR6HYxZGg"}]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_enc?\"\n"

=== response without a needed kind of key: rejected as a failed fetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_enc;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_enc {
  internal;
  if ($http_x_mode = enc) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"e1","alg":"dir","k":"qgGQviSZqg5DCoH3WbEmaQ6iBRIoOevTyYqR6HYxZGg"}]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- more_headers
X-Mode: enc
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_enc?\"\nhttp subrequest \"/jwks_enc?\"\n"

=== response without a needed kind of key: cached keys still used
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_enc;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_enc {
  internal;
  if ($http_x_mode = enc) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"e1","alg":"dir","k":"qgGQviSZqg5DCoH3WbEmaQ6iBRIoOevTyYqR6HYxZGg"}]}'; }
  rewrite ^ /test1.jwks last;
}
set $data_dir $TEST_NGINX_DATA_DIR;
include $TEST_NGINX_CONF_DIR/key.conf;
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_enc?\"\nhttp subrequest \"/jwks_enc?\"\n"

=== nested refresh_on_miss: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  if ($arg_k) { set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..Tk3Q6nHz-xBKFFCD.RNK_C53VLfSHmOvJOHDFs87Xy-Yw_sC9KmEgf741KmppLBpAGwQQDnkV4omfBFintPPJwWUY1_JgdJsTZSd4GDqUeSMRtFaaE_Du3FuFyZr8M1WVzovui9TEYH7YuBFEtrRtwJcsT6DqkbDbmdIqlu-Q7LVVHymJg6eDUH8k8yMWdJiE_Qdzw2OtMsHnom95rkhh1cB5SF16.CmHeX-C7V_5JkTa6G3kO_g; }
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  auth_jwt_key_request /nested.jwks;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /nested.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/nested.jwks?\"\n"

=== nested refresh_on_miss: unknown inner kid refetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  if ($arg_k) { set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..Tk3Q6nHz-xBKFFCD.RNK_C53VLfSHmOvJOHDFs87Xy-Yw_sC9KmEgf741KmppLBpAGwQQDnkV4omfBFintPPJwWUY1_JgdJsTZSd4GDqUeSMRtFaaE_Du3FuFyZr8M1WVzovui9TEYH7YuBFEtrRtwJcsT6DqkbDbmdIqlu-Q7LVVHymJg6eDUH8k8yMWdJiE_Qdzw2OtMsHnom95rkhh1cB5SF16.CmHeX-C7V_5JkTa6G3kO_g; }
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  auth_jwt_key_request /nested.jwks;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /nested.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/nested.jwks?\"\nhttp subrequest \"/nested.jwks?\"\n"

=== shared key request across types: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_types;
auth_jwt_key_cache 30s refresh_on_miss;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_types {
  internal;
  set $jwks jwe_nested.jwks;
  if ($http_x_mode = sig) { set $jwks jwe_sig.jwks; }
  alias $TEST_NGINX_DATA_DIR/jwe/$jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /encrypted
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIn0.oV3hO3IwNIqEY8Sals8Lxm9DXQM2n1FhCpWvP7fr66CA_WHJrYHqH1koh2K2dZKqX3tjfT_BSftbuJhtticDrvhttWl3oE1qQVPIUwes4e-nkDWJx4_ekGj4IrnPOu-83Pj0Ai5asH7xM6wY2BGLMdTPHgVaAeChJj0J6ZDW26pTRgtfNFov48J7u8oZMuJwbUoIlmhT4GGenq1VKUIG0b3yqVKQHEmsejvCXzhrDxjX20typKpVzD9_-aVJ0xxDLA5Z1B_F9kXpM9K4x8S2JkJcIzZTvnW7f9YZIaEF-7PPJr4rogKnAgmj7RhYRRcXwvR-bVdAO4f0uDS7-YhPsw.Z34V4VEnA1gnCAPx.ZQNSqTo6e6KZaFzPfrPIh9ZSWuI6uJISSHXKijUhJ-o-7gJsjoBIvdXLu_4ebN_jKvtKCuW6HMYatpD0B4Lnpar960OmP5gE-ml9kWY0qJq_-qMQszTHzRZ3Etex-uc9uhARFVOyT1UBX1Biq75MtlNlaat1TDi6hPruzLdeooDS-4cYvcYJfEgG.vhVIaQvVGFsTBBoTkuQf7w
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_types?\"\n"

=== shared key request across types: response without decryption keys is a failed fetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_types;
auth_jwt_key_cache 30s refresh_on_miss;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_types {
  internal;
  set $jwks jwe_nested.jwks;
  if ($http_x_mode = sig) { set $jwks jwe_sig.jwks; }
  alias $TEST_NGINX_DATA_DIR/jwe/$jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /signed
--- more_headers
X-Mode: sig
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_types?\"\nhttp subrequest \"/jwks_types?\"\n"

=== shared key request across types: decryption keys are still cached
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_types;
auth_jwt_key_cache 30s refresh_on_miss;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_types {
  internal;
  set $jwks jwe_nested.jwks;
  if ($http_x_mode = sig) { set $jwks jwe_sig.jwks; }
  alias $TEST_NGINX_DATA_DIR/jwe/$jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /encrypted
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIn0.oV3hO3IwNIqEY8Sals8Lxm9DXQM2n1FhCpWvP7fr66CA_WHJrYHqH1koh2K2dZKqX3tjfT_BSftbuJhtticDrvhttWl3oE1qQVPIUwes4e-nkDWJx4_ekGj4IrnPOu-83Pj0Ai5asH7xM6wY2BGLMdTPHgVaAeChJj0J6ZDW26pTRgtfNFov48J7u8oZMuJwbUoIlmhT4GGenq1VKUIG0b3yqVKQHEmsejvCXzhrDxjX20typKpVzD9_-aVJ0xxDLA5Z1B_F9kXpM9K4x8S2JkJcIzZTvnW7f9YZIaEF-7PPJr4rogKnAgmj7RhYRRcXwvR-bVdAO4f0uDS7-YhPsw.Z34V4VEnA1gnCAPx.ZQNSqTo6e6KZaFzPfrPIh9ZSWuI6uJISSHXKijUhJ-o-7gJsjoBIvdXLu_4ebN_jKvtKCuW6HMYatpD0B4Lnpar960OmP5gE-ml9kWY0qJq_-qMQszTHzRZ3Etex-uc9uhARFVOyT1UBX1Biq75MtlNlaat1TDi6hPruzLdeooDS-4cYvcYJfEgG.vhVIaQvVGFsTBBoTkuQf7w
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_types?\"\nhttp subrequest \"/jwks_types?\"\n"

=== use-less HS key is not a decryption key: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_hs;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_hs {
  internal;
  if ($http_x_mode = new) { return 200 '{"keys":[{"kty":"oct","use":"sig","kid":"test2","alg":"HS384","k":"dGVzdDIuc2VjcmV0"}]}'; }
  return 200 '{"keys":[{"kty":"oct","kid":"test1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}';
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_hs?\"\n"

=== use-less HS key is not a decryption key: rotated key is accepted
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t $test1_jwt;
  if ($arg_k) { set $t $test2_jwt; }
  auth_jwt "" token=$t;
  auth_jwt_key_request /jwks_hs;
  auth_jwt_key_cache 30s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_hs {
  internal;
  if ($http_x_mode = new) { return 200 '{"keys":[{"kty":"oct","use":"sig","kid":"test2","alg":"HS384","k":"dGVzdDIuc2VjcmV0"}]}'; }
  return 200 '{"keys":[{"kty":"oct","kid":"test1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}';
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /?k=1
--- more_headers
X-Mode: new
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_hs?\"\nhttp subrequest \"/jwks_hs?\"\n"

=== cached generation without decryption keys: signed location fills the cache
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 31s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  set $jwks jwe_nested.jwks;
  if ($http_x_mode = sig) { set $jwks jwe_sig.jwks; }
  alias $TEST_NGINX_DATA_DIR/jwe/$jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /signed
--- more_headers
X-Mode: sig
--- wait: 1.2
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\n"

=== cached generation without decryption keys: encrypted location fetches again
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 31s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  set $jwks jwe_nested.jwks;
  if ($http_x_mode = sig) { set $jwks jwe_sig.jwks; }
  alias $TEST_NGINX_DATA_DIR/jwe/$jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /encrypted
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIn0.oV3hO3IwNIqEY8Sals8Lxm9DXQM2n1FhCpWvP7fr66CA_WHJrYHqH1koh2K2dZKqX3tjfT_BSftbuJhtticDrvhttWl3oE1qQVPIUwes4e-nkDWJx4_ekGj4IrnPOu-83Pj0Ai5asH7xM6wY2BGLMdTPHgVaAeChJj0J6ZDW26pTRgtfNFov48J7u8oZMuJwbUoIlmhT4GGenq1VKUIG0b3yqVKQHEmsejvCXzhrDxjX20typKpVzD9_-aVJ0xxDLA5Z1B_F9kXpM9K4x8S2JkJcIzZTvnW7f9YZIaEF-7PPJr4rogKnAgmj7RhYRRcXwvR-bVdAO4f0uDS7-YhPsw.Z34V4VEnA1gnCAPx.ZQNSqTo6e6KZaFzPfrPIh9ZSWuI6uJISSHXKijUhJ-o-7gJsjoBIvdXLu_4ebN_jKvtKCuW6HMYatpD0B4Lnpar960OmP5gE-ml9kWY0qJq_-qMQszTHzRZ3Etex-uc9uhARFVOyT1UBX1Biq75MtlNlaat1TDi6hPruzLdeooDS-4cYvcYJfEgG.vhVIaQvVGFsTBBoTkuQf7w
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\nhttp subrequest \"/jwks_part?\"\n"

=== cached generation without decryption keys for nested: signed location fills the cache
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 32s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  set $jwks jwe_nested.jwks;
  if ($http_x_mode = sig) { set $jwks jwe_sig.jwks; }
  alias $TEST_NGINX_DATA_DIR/jwe/$jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /signed
--- more_headers
X-Mode: sig
--- wait: 1.2
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\n"

=== cached generation without decryption keys for nested: nested location fetches again
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 32s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  set $jwks jwe_nested.jwks;
  if ($http_x_mode = sig) { set $jwks jwe_sig.jwks; }
  alias $TEST_NGINX_DATA_DIR/jwe/$jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /nested
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\nhttp subrequest \"/jwks_part?\"\n"

=== upstream without decryption keys: signed location fills the cache
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 33s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  return 200 '{"keys":[{"kty":"oct","use":"sig","kid":"test1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}';
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /signed
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\n"

=== upstream without decryption keys: encrypted location is rejected after fetching again
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 33s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  return 200 '{"keys":[{"kty":"oct","use":"sig","kid":"test1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}';
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /encrypted
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIn0.oV3hO3IwNIqEY8Sals8Lxm9DXQM2n1FhCpWvP7fr66CA_WHJrYHqH1koh2K2dZKqX3tjfT_BSftbuJhtticDrvhttWl3oE1qQVPIUwes4e-nkDWJx4_ekGj4IrnPOu-83Pj0Ai5asH7xM6wY2BGLMdTPHgVaAeChJj0J6ZDW26pTRgtfNFov48J7u8oZMuJwbUoIlmhT4GGenq1VKUIG0b3yqVKQHEmsejvCXzhrDxjX20typKpVzD9_-aVJ0xxDLA5Z1B_F9kXpM9K4x8S2JkJcIzZTvnW7f9YZIaEF-7PPJr4rogKnAgmj7RhYRRcXwvR-bVdAO4f0uDS7-YhPsw.Z34V4VEnA1gnCAPx.ZQNSqTo6e6KZaFzPfrPIh9ZSWuI6uJISSHXKijUhJ-o-7gJsjoBIvdXLu_4ebN_jKvtKCuW6HMYatpD0B4Lnpar960OmP5gE-ml9kWY0qJq_-qMQszTHzRZ3Etex-uc9uhARFVOyT1UBX1Biq75MtlNlaat1TDi6hPruzLdeooDS-4cYvcYJfEgG.vhVIaQvVGFsTBBoTkuQf7w
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\nhttp subrequest \"/jwks_part?\"\n"

=== upstream without decryption keys: encrypted location is no second fetch within the refresh interval
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 33s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  return 200 '{"keys":[{"kty":"oct","use":"sig","kid":"test1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}';
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /encrypted
--- more_headers
Authorization: Bearer eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00iLCJraWQiOiJyc2ExIn0.oV3hO3IwNIqEY8Sals8Lxm9DXQM2n1FhCpWvP7fr66CA_WHJrYHqH1koh2K2dZKqX3tjfT_BSftbuJhtticDrvhttWl3oE1qQVPIUwes4e-nkDWJx4_ekGj4IrnPOu-83Pj0Ai5asH7xM6wY2BGLMdTPHgVaAeChJj0J6ZDW26pTRgtfNFov48J7u8oZMuJwbUoIlmhT4GGenq1VKUIG0b3yqVKQHEmsejvCXzhrDxjX20typKpVzD9_-aVJ0xxDLA5Z1B_F9kXpM9K4x8S2JkJcIzZTvnW7f9YZIaEF-7PPJr4rogKnAgmj7RhYRRcXwvR-bVdAO4f0uDS7-YhPsw.Z34V4VEnA1gnCAPx.ZQNSqTo6e6KZaFzPfrPIh9ZSWuI6uJISSHXKijUhJ-o-7gJsjoBIvdXLu_4ebN_jKvtKCuW6HMYatpD0B4Lnpar960OmP5gE-ml9kWY0qJq_-qMQszTHzRZ3Etex-uc9uhARFVOyT1UBX1Biq75MtlNlaat1TDi6hPruzLdeooDS-4cYvcYJfEgG.vhVIaQvVGFsTBBoTkuQf7w
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\nhttp subrequest \"/jwks_part?\"\n"

=== upstream without decryption keys: signed location keeps the cached keys
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
auth_jwt_key_request /jwks_part;
auth_jwt_key_cache 33s;
include $TEST_NGINX_CONF_DIR/jwt.conf;
location /encrypted {
  auth_jwt "";
  auth_jwt_type encrypted;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /nested {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location /signed {
  auth_jwt "" token=$test1_jwt;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  return 200 '{"keys":[{"kty":"oct","use":"sig","kid":"test1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}';
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /signed
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\nhttp subrequest \"/jwks_part?\"\n"

=== decryption keys from a key file: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt_key_request /jwks_part;
  auth_jwt_key_cache 34s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\n"

=== decryption keys from a key file: cached signature keys are used
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
  auth_jwt_key_request /jwks_part;
  auth_jwt_key_cache 34s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_part {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_part?\"\n"

=== nested without signature validation: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  auth_jwt_validate_sig off;
  auth_jwt_key_request /jwks_enc_only;
  auth_jwt_key_cache 35s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_enc_only {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_enc_only?\"\n"

=== nested without signature validation: cached decryption keys are used
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  set $t eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw;
  auth_jwt "" token=$t;
  auth_jwt_type nested;
  auth_jwt_validate_sig off;
  auth_jwt_key_request /jwks_enc_only;
  auth_jwt_key_cache 35s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /jwks_enc_only {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/jwks_enc_only?\"\n"

=== nested with a key request per key kind: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /split_sig.jwks;
  auth_jwt_key_request /split_enc.jwks;
  auth_jwt_key_cache 36s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /split_sig.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
location = /split_enc.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/split_sig.jwks?\"\nhttp subrequest \"/split_enc.jwks?\"\n"

=== nested with a key request per key kind: cached responses are used within 1s
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /split_sig.jwks;
  auth_jwt_key_request /split_enc.jwks;
  auth_jwt_key_cache 36s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /split_sig.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
location = /split_enc.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/split_sig.jwks?\"\nhttp subrequest \"/split_enc.jwks?\"\n"

=== nested with a key request per key kind: both stay cached after the refresh interval
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /split_sig.jwks;
  auth_jwt_key_request /split_enc.jwks;
  auth_jwt_key_cache 36s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /split_sig.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
location = /split_enc.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/split_sig.jwks?\"\nhttp subrequest \"/split_enc.jwks?\"\n"

=== nested with key requests lacking a kind: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /split_sig.jwks;
  auth_jwt_key_request /split_sig2.jwks;
  auth_jwt_key_cache 35s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /split_sig.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
location = /split_sig2.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- wait: 1.2
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/split_sig.jwks?\"\nhttp subrequest \"/split_sig2.jwks?\"\n"

=== nested with key requests lacking a kind: both are fetched again after the refresh interval
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /split_sig.jwks;
  auth_jwt_key_request /split_sig2.jwks;
  auth_jwt_key_cache 35s;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /split_sig.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
location = /split_sig2.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_sig.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/split_sig.jwks?\"\nhttp subrequest \"/split_sig2.jwks?\"\nhttp subrequest \"/split_sig.jwks?\"\nhttp subrequest \"/split_sig2.jwks?\"\n"

=== encrypted refresh_on_miss: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /outer_enc.jwks;
  auth_jwt_key_cache 37s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /outer_enc.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/outer_enc.jwks?\"\n"

=== encrypted refresh_on_miss: unknown kid refetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /outer_enc.jwks;
  auth_jwt_key_cache 37s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /outer_enc.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoibm9raWQifQ..sUCRC_uxZoncOtZn.w7CVZ3k9VURF8m_G6ir3eHSry-HIcNJ_1LG9udW5F_4FEEkKDhwiszLy0_-jYTBVzKwGCa2vmswM25Vzpnrh552235jzOWFg7uevNf64aU0y-FYy3vRUa22KzSACvJJRe5gnmfpQA3Qaa2jrvZfCIn2dTrl17QcjFMV9Z6u_qWlw770qskyVoWJYi3BFcXkf.gAI5hLTszPy0hKyre9jKJQ
--- error_code: 401
--- error_log: failed to decrypt jwe token
--- grep_error_log_out eval
"http subrequest \"/outer_enc.jwks?\"\nhttp subrequest \"/outer_enc.jwks?\"\n"

=== nested refresh_on_miss with an unknown outer kid: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /outer_nested.jwks;
  auth_jwt_key_cache 38s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /outer_nested.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- wait: 1.2
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/outer_nested.jwks?\"\n"

=== nested refresh_on_miss with an unknown outer kid: refetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /outer_nested.jwks;
  auth_jwt_key_cache 38s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /outer_nested.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoibm9raWQifQ..sUCRC_uxZoncOtZn.w7CVZ3k9VURF8m_G6ir3eHSry-HIcNJ_1LG9udW5F_4FEEkKDhwiszLy0_-jYTBVzKwGCa2vmswM25Vzpnrh552235jzOWFg7uevNf64aU0y-FYy3vRUa22KzSACvJJRe5gnmfpQA3Qaa2jrvZfCIn2dTrl17QcjFMV9Z6u_qWlw770qskyVoWJYi3BFcXkf.gAI5hLTszPy0hKyre9jKJQ
--- error_code: 401
--- error_log: failed to decrypt jwe token
--- grep_error_log_out eval
"http subrequest \"/outer_nested.jwks?\"\nhttp subrequest \"/outer_nested.jwks?\"\n"

=== nested refresh_on_miss with an unknown outer kid: unknown inner kid still refetches
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /outer_nested.jwks;
  auth_jwt_key_cache 38s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /outer_nested.jwks {
  internal;
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..Tk3Q6nHz-xBKFFCD.RNK_C53VLfSHmOvJOHDFs87Xy-Yw_sC9KmEgf741KmppLBpAGwQQDnkV4omfBFintPPJwWUY1_JgdJsTZSd4GDqUeSMRtFaaE_Du3FuFyZr8M1WVzovui9TEYH7YuBFEtrRtwJcsT6DqkbDbmdIqlu-Q7LVVHymJg6eDUH8k8yMWdJiE_Qdzw2OtMsHnom95rkhh1cB5SF16.CmHeX-C7V_5JkTa6G3kO_g
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/outer_nested.jwks?\"\nhttp subrequest \"/outer_nested.jwks?\"\n"

=== encrypted refresh_on_miss after decryption key rotation: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /rotate_enc.jwks;
  auth_jwt_key_cache 39s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_enc.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- wait: 1.2
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/rotate_enc.jwks?\"\n"

=== encrypted refresh_on_miss after decryption key rotation: token without kid does not refetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /rotate_enc.jwks;
  auth_jwt_key_cache 39s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_enc.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
X-Mode: new
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/rotate_enc.jwks?\"\n"

=== encrypted refresh_on_miss after decryption key rotation: new kid is accepted
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /rotate_enc.jwks;
  auth_jwt_key_cache 39s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_enc.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
X-Mode: new
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rotate_enc.jwks?\"\nhttp subrequest \"/rotate_enc.jwks?\"\n"

=== encrypted refresh_on_miss after decryption key rotation: known kid does not refetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type encrypted;
  auth_jwt_key_request /rotate_enc.jwks;
  auth_jwt_key_cache 39s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_enc.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
X-Mode: new
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSJ9..QVUtMuICdvyijtJo.NfavxxmHTHqPO5IRyCKslPQqlTc7oZL5-BsIXv11cEImkLsCnQ.EFsQJ_9JGnIB-dSaG1nkAg
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rotate_enc.jwks?\"\nhttp subrequest \"/rotate_enc.jwks?\"\n"

=== nested refresh_on_miss after decryption key rotation: warm up
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /rotate_nested.jwks;
  auth_jwt_key_cache 41s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_nested.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},{"kty":"oct","use":"sig","kid":"dir1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- wait: 1.2
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/rotate_nested.jwks?\"\n"

=== nested refresh_on_miss after decryption key rotation: token without kid does not refetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /rotate_nested.jwks;
  auth_jwt_key_cache 41s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_nested.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},{"kty":"oct","use":"sig","kid":"dir1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
X-Mode: new
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..AAAAAAAAAAAAAAAA.AAAA.AAAAAAAAAAAAAAAAAAAAAA
--- error_code: 401
--- grep_error_log_out eval
"http subrequest \"/rotate_nested.jwks?\"\n"

=== nested refresh_on_miss after decryption key rotation: new kid is accepted
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /rotate_nested.jwks;
  auth_jwt_key_cache 41s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_nested.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},{"kty":"oct","use":"sig","kid":"dir1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
X-Mode: new
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rotate_nested.jwks?\"\nhttp subrequest \"/rotate_nested.jwks?\"\n"

=== nested refresh_on_miss after decryption key rotation: known kid does not refetch
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt "";
  auth_jwt_type nested;
  auth_jwt_key_request /rotate_nested.jwks;
  auth_jwt_key_cache 41s refresh_on_miss;
  include $TEST_NGINX_CONF_DIR/authorized_proxy.conf;
}
location = /rotate_nested.jwks {
  internal;
  if ($http_x_mode != new) { return 200 '{"keys":[{"kty":"oct","use":"enc","kid":"old","alg":"dir","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},{"kty":"oct","use":"sig","kid":"dir1","alg":"HS256","k":"dGVzdDEuc2VjcmV0"}]}'; }
  alias $TEST_NGINX_DATA_DIR/jwe/jwe_nested.jwks;
}
--- log_level: debug
--- grep_error_log eval: qr/http subrequest "[^"]+"/
--- request
GET /
--- more_headers
X-Mode: new
Authorization: Bearer eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiZGlyMSIsImN0eSI6IkpXVCJ9..XmeXOCB6xutbOa8a.mewcQYCD76fcAK6sMp4sUrLFgwzZAVNNAyJ-JNBqF-nkF3mLtJoJv3VnGZzRogFIfnfi8UslU1KYja7bU5gJnhXY7Urx-342WVfC6tJ_75u0P0RWhoNP3FUbzFeOTnNKqPkHdjUSnQ5sBQaTQMZOmYJYEMNZtpprytWwZGxTPFKyxaLLazBbPmPBfwbRjBJ-rAXSDf4.wVlyywHzjlDFE6aZbqZijw
--- error_code: 200
--- grep_error_log_out eval
"http subrequest \"/rotate_nested.jwks?\"\nhttp subrequest \"/rotate_nested.jwks?\"\n"
