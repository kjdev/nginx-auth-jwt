use Test::Nginx::Socket 'no_plan';

no_root_location();
no_shuffle();

# Write the initial revocation list, then replace it from a background
# process two seconds later.  The request is held back for four seconds so
# it is handled after the replacement, with reload=1s guaranteeing a stat()
# in between.
sub main::prepare {
    my ($name, $initial, $action) = @_;
    my $path = "$ENV{TEST_NGINX_SERVER_ROOT}/html/auth-jwt-reload-$name.json";

    unlink $path;
    open(my $fh, '>', $path) or die "cannot write $path: $!";
    print $fh $initial;
    close($fh);

    my $cmd;
    if ($action eq 'remove') {
        $cmd = "rm -f $path";
    } else {
        my $tmp = "$path.new";
        $cmd = "printf '%s' '$action' > $tmp && mv $tmp $path";
    }

    system("(sleep 2; $cmd) >/dev/null 2>&1 &");
}

# Replace the list several times from a background process.  Each step is
# [seconds to wait before it, new content].
sub main::prepare_steps {
    my ($name, $initial, @steps) = @_;
    my $path = "$ENV{TEST_NGINX_SERVER_ROOT}/html/auth-jwt-reload-$name.json";

    unlink $path;
    open(my $fh, '>', $path) or die "cannot write $path: $!";
    print $fh $initial;
    close($fh);

    my $cmd = join('; ', map {
        my ($wait, $content) = @$_;
        "sleep $wait; printf '%s' '$content' > $path.new && mv $path.new $path";
    } @steps);

    system("($cmd) >/dev/null 2>&1 &");
}

# Run arbitrary shell steps against the list path from a background
# process.  Each step is [seconds to wait before it, shell command]; $path
# is available to the command.
sub main::prepare_cmds {
    my ($name, $initial, @steps) = @_;
    my $path = "$ENV{TEST_NGINX_SERVER_ROOT}/html/auth-jwt-reload-$name.json";

    unlink $path;
    open(my $fh, '>', $path) or die "cannot write $path: $!";
    print $fh $initial;
    close($fh);

    my $cmd = join('; ', map {
        my ($wait, $c) = @$_;
        $c =~ s/\$path/$path/g;
        "sleep $wait; $c";
    } @steps);

    system("($cmd) >/dev/null 2>&1 &");
}

run_tests();

__DATA__

=== test: reload= picks up a sub added to the list
--- post_setup_server_root
main::prepare('add', '{"nobody":{}}', '{"test1.identifier":{"locked_reason":"x"}}');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-add.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 401
--- error_log
rejected due to sub in revocation list
reloaded revocation list

=== test: reload= picks up a sub removed from the list
--- post_setup_server_root
main::prepare('del', '{"test1.identifier":{"locked_reason":"x"}}', '{"nobody":{}}');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-del.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 200

=== test: without reload= the list is not followed
--- post_setup_server_root
main::prepare('static', '{"nobody":{}}', '{"test1.identifier":{"locked_reason":"x"}}');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-static.json;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 200

=== test: a broken file keeps the previous list
--- post_setup_server_root
main::prepare('broken', '{"test1.identifier":{"locked_reason":"x"}}', '{broken');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-broken.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 401
--- error_log
rejected due to sub in revocation list
failed to reload revocation list

=== test: a fixed file is loaded after a failed reload
--- post_setup_server_root
main::prepare_steps('recover', '{"nobody":{}}', [2, '{broken'], [4, '{"test1.identifier":{"locked_reason":"x"}}']);
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-recover.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 20
--- error_code: 200
--- error_log
failed to reload revocation list
reloaded revocation list
rejected due to sub in revocation list

=== test: reload= picks up a kid added to the list
--- post_setup_server_root
main::prepare('kid', '{"nobody":{}}', '{"test1":{"revocation_reason":"x"}}');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_kid $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-kid.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 401
--- error_log
rejected due to kid in revocation list
reloaded revocation list

=== test: a non-object file keeps the previous list
--- post_setup_server_root
main::prepare('array', '{"test1.identifier":{"locked_reason":"x"}}', '[]');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-array.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 401
--- error_log
rejected due to sub in revocation list
failed to reload revocation list

=== test: a removed file keeps the previous list
--- post_setup_server_root
main::prepare('gone', '{"test1.identifier":{"locked_reason":"x"}}', 'remove');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-gone.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 401
--- error_log
rejected due to sub in revocation list
is not accessible, keeping previous list

=== test: the same file with and without reload= is followed
--- post_setup_server_root
main::prepare('shared', '{"nobody":{}}', '{"test1.identifier":{"locked_reason":"x"}}');
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-shared.json;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-shared.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 401
--- error_log
rejected due to sub in revocation list

=== test: reload= is accepted by auth_jwt_revocation_list_kid
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt_revocation_list_kid $TEST_NGINX_DATA_DIR/revocation_list_kid/revocation_list_kid.json reload=1s;
}
--- request
    GET /
--- error_code: 200

=== test: reload= below one second is rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt_revocation_list_sub $TEST_NGINX_DATA_DIR/revocation_list_sub/revocation_list_sub.json reload=500ms;
}
--- must_die

=== test: reload=0s is rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt_revocation_list_sub $TEST_NGINX_DATA_DIR/revocation_list_sub/revocation_list_sub.json reload=0s;
}
--- must_die

=== test: reload= without a value is rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt_revocation_list_sub $TEST_NGINX_DATA_DIR/revocation_list_sub/revocation_list_sub.json reload=;
}
--- must_die

=== test: an unknown second parameter is rejected
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt_revocation_list_sub $TEST_NGINX_DATA_DIR/revocation_list_sub/revocation_list_sub.json interval=1s;
}
--- must_die

=== test: a broken file at startup is still a configuration error with reload=
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
location / {
  auth_jwt_revocation_list_sub $TEST_NGINX_DATA_DIR/revocation_list_sub/invalid_json_revocation_list_sub.json reload=1s;
}
--- must_die

=== test: a FIFO replacing the list does not block the worker
--- post_setup_server_root
main::prepare_cmds('fifo', '{"test1.identifier":{"locked_reason":"x"}}', [2, 'mkfifo $path.new && mv $path.new $path']);
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-fifo.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: close\r\n\r\n"]
--- raw_request_middle_delay: 4
--- timeout: 15
--- error_code: 401
--- error_log
rejected due to sub in revocation list
is not a regular file, keeping previous list

=== test: a list that becomes readable again is reloaded
--- skip_eval
4: $> == 0
--- post_setup_server_root
main::prepare_cmds('perm', '{"nobody":{}}', [2, 'printf %s \'{"test1.identifier":{"locked_reason":"x"}}\' > $path.new && chmod 000 $path.new && mv $path.new $path'], [3, 'chmod 644 $path']);
--- http_config
include $TEST_NGINX_CONF_DIR/authorized_server.conf;
--- config
include $TEST_NGINX_CONF_DIR/jwt.conf;
location / {
  auth_jwt "" token=$test1_jwt;
  auth_jwt_key_file $TEST_NGINX_DATA_DIR/test1.jwks;
  auth_jwt_revocation_list_sub $TEST_NGINX_SERVER_ROOT/html/auth-jwt-reload-perm.json reload=1s;
}
--- raw_request eval
["GET / HTTP/1.1\r\nHost: localhost\r\n", "Connection: keep-alive\r\n\r\n", "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"]
--- raw_request_middle_delay: 3
--- timeout: 20
--- error_log
failed to read revocation list
rejected due to sub in revocation list
reloaded revocation list
