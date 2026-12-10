use Test::Nginx::Socket 'no_plan';

no_root_location();
no_shuffle();

run_tests();

__DATA__

=== duplicate directive
--- config
location / {
  auth_jwt_key_cache 1s;
  auth_jwt_key_cache 2s;
}
--- must_die

=== invalid time
--- config
location / {
  auth_jwt_key_cache invalid;
}
--- must_die

=== invalid parameter
--- config
location / {
  auth_jwt_key_cache 1s unknown;
}
--- must_die
