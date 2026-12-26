# SPDX-FileCopyrightText: 2021 Frank Hunleth
# SPDX-FileCopyrightText: 2026 James Harton
#
# SPDX-License-Identifier: Apache-2.0
#
defmodule MdnsLite.Table.BuilderTest do
  use ExUnit.Case

  import MdnsLite.DNS
  alias MdnsLite.Options
  alias MdnsLite.Table.Builder

  doctest MdnsLite.Table.Builder

  test "Adds A and AAAA records" do
    config = %Options{} |> Options.add_hosts(["nerves-1234"])
    table = Builder.from_options(config)

    assert dns_rr(
             class: :in,
             type: :a,
             ttl: 120,
             domain: ~c"nerves-1234.local",
             data: :ipv4_address
           ) in table

    assert dns_rr(
             class: :in,
             type: :aaaa,
             ttl: 120,
             domain: ~c"nerves-1234.local",
             data: :ipv6_address
           ) in table
  end

  test "Adds PTR records" do
    config = %Options{} |> Options.add_hosts(["nerves-1234"])
    table = Builder.from_options(config)

    assert dns_rr(
             class: :in,
             type: :ptr,
             ttl: 120,
             domain: :ipv4_arpa_address,
             data: ~c"nerves-1234.local"
           ) in table

    assert dns_rr(
             class: :in,
             type: :ptr,
             ttl: 120,
             domain: :ipv6_arpa_address,
             data: ~c"nerves-1234.local"
           ) in table
  end

  test "Uses ttl for host name records and service_ttl for the rest" do
    config =
      Options.new(
        hosts: ["nerves-1234"],
        ttl: 30,
        service_ttl: 600,
        services: [%{id: :http, protocol: "http", transport: "tcp", port: 80}]
      )

    ttls =
      for dns_rr(type: type, domain: domain, ttl: ttl) <- Builder.from_options(config),
          into: MapSet.new(),
          do: {type, domain, ttl}

    assert ttls ==
             MapSet.new([
               {:a, ~c"nerves-1234.local", 30},
               {:aaaa, ~c"nerves-1234.local", 30},
               {:ptr, :ipv4_arpa_address, 30},
               {:ptr, :ipv6_arpa_address, 30},
               {:srv, ~c"nerves-1234._http._tcp.local", 30},
               {:ptr, ~c"_services._dns-sd._udp.local", 600},
               {:ptr, ~c"_http._tcp.local", 600},
               {:txt, ~c"nerves-1234._http._tcp.local", 600}
             ])
  end
end
