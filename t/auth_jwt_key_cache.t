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
