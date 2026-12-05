# Graph Report - USMD-RDSH  (2026-12-05)

## Corpus Check
- cluster-only mode — file stats not available

## Summary
- 6229 nodes · 16340 edges · 239 communities (126 shown, 113 thin omitted)
- Extraction: 86% EXTRACTED · 14% INFERRED · 0% AMBIGUOUS · INFERRED: 2269 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `a740337f`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Community 0
- Community 1
- Community 2
- Community 3
- Community 4
- Community 5
- Community 6
- Community 7
- Community 8
- Community 9
- Community 10
- Community 11
- Community 12
- Community 13
- Community 14
- Community 15
- Community 16
- Community 17
- Community 18
- Community 19
- Community 20
- Community 21
- Community 22
- Community 23
- Community 24
- Community 25
- Community 26
- Community 27
- Community 28
- Community 29
- Community 30
- Community 31
- Community 32
- Community 33
- Community 34
- Community 35
- Community 36
- Community 37
- Community 38
- Community 39
- Community 40
- Community 41
- Community 42
- Community 43
- Community 44
- Community 45
- Community 46
- Community 47
- Community 48
- Community 49
- Community 50
- Community 51
- Community 52
- Community 53
- Community 54
- Community 55
- Community 56
- Community 57
- Community 58
- Community 59
- Community 60
- Community 61
- Community 62
- Community 63
- Community 64
- Community 65
- Community 66
- Community 67
- Community 68
- Community 69
- Community 70
- Community 71
- Community 72
- Community 73
- Community 74
- Community 75
- Community 76
- Community 77
- Community 78
- Community 79
- Community 80
- Community 81
- Community 82
- Community 83
- Community 84
- Community 85
- Community 86
- Community 87
- Community 88
- Community 89
- Community 90
- Community 91
- Community 92
- Community 93
- Community 94
- Community 95
- Community 96
- Community 97
- Community 98
- Community 99
- Community 100
- Community 101
- Community 102
- Community 103
- Community 104
- Community 105
- Community 106
- Community 107
- Community 108
- Community 109
- Community 110
- Community 111
- Community 112
- Community 114
- Community 116
- Community 118
- Community 119
- Community 120
- Community 121
- Community 122
- Community 124
- Community 125
- Community 126
- Community 127
- Community 129
- Community 130
- Community 131
- Community 132
- Community 133
- Community 134
- Community 135
- Community 136
- Community 137
- Community 138
- Community 139
- Community 140
- Community 141
- Community 143
- Community 144
- Community 145
- Community 146
- Community 147
- Community 148
- Community 149
- Community 151
- Community 152
- Community 153
- Community 154
- Community 155
- Community 156
- Community 157
- Community 158
- Community 159
- Community 160
- Community 161
- Community 162
- Community 163
- Community 164
- Community 165
- Community 166
- Community 167
- Community 168
- Community 169
- Community 170
- Community 171
- Community 172
- Community 173
- Community 174
- Community 175
- Community 176
- Community 177
- Community 178
- Community 179
- Community 180
- Community 181
- Community 182
- Community 184
- Community 185
- Community 186
- Community 187
- Community 189
- Community 197
- Community 199
- Community 200
- Community 229
- Community 230

## God Nodes (most connected - your core abstractions)
1. `Node` - 244 edges
2. `Result` - 142 edges
3. `Reader` - 117 edges
4. `WireError` - 105 edges
5. `Writer` - 90 edges
6. `Node` - 89 edges
7. `ErrorKind` - 84 edges
8. `NodeState` - 82 edges
9. `NodeDaemon` - 80 edges
10. `State` - 79 edges

## Surprising Connections (you probably didn't know these)
- `test_cli_prefix_length_matches_the_wire()` --uses--> `ServiceAreaConfig`  [INFERRED]
  tests/test_authority_services.py → src/usmd_rdsh/cli/views/domain.py
- `TestBestNodeForDependency` --uses--> `Node`  [INFERRED]
  tests/test_mutation_dependency_rank.py → usmd/node/node.py
- `TestEdbParser` --uses--> `EdbParser`  [INFERRED]
  tests/test_usd.py → usmd/domain/edb.py
- `TestMarkPeerInactive` --uses--> `UnifiedSystemDomain`  [INFERRED]
  tests/test_daemon_nrt.py → usmd/domain/usd.py
- `TestOnPeerDiscovered` --uses--> `UnifiedSystemDomain`  [INFERRED]
  tests/test_daemon_nrt.py → usmd/domain/usd.py

## Import Cycles
- 5-file cycle: `src/usmd_rdsh/cli/runtime.py -> src/usmd_rdsh/cli/store.py -> src/usmd_rdsh/cli/yaml_config.py -> src/usmd_rdsh/cli/views/__init__.py -> src/usmd_rdsh/cli/views/system.py -> src/usmd_rdsh/cli/runtime.py`

## Communities (239 total, 113 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.02
Nodes (35): BitOrder, BitVec, Lsb, Msb, reverse_bit_order(), BitDecoder, Frame, FrameDecoder (+27 more)

### Community 1 - "Community 1"
Cohesion: 0.03
Nodes (37): TestBestNodeForDependency, ed_keypair(), handler(), handler_ctx(), usd_config(), ed_keypair(), handler_ctx(), _make_err_response() (+29 more)

### Community 2 - "Community 2"
Cohesion: 0.03
Nodes (25): TestMutationAssignment, TestMutationCatalog, TestServiceLifecycleRunner, runner(), TestServiceUpdateFlow, runner(), local_mutation_apply_branch(), _node_has_usd_operator_role() (+17 more)

### Community 3 - "Community 3"
Cohesion: 0.03
Nodes (23): Subscription, get_node_properties(), NodeProperties, HereIAmData, HereIAmReceivedEvent, nndp_ports(), test_nndp_packet_send_receive(), payload_provider() (+15 more)

### Community 4 - "Community 4"
Cohesion: 0.04
Nodes (43): execute_nal_revoke(), execute_node_rekey(), execute_properties_export(), execute_properties_import(), FileInput, _node(), RevokeInput, apply_local() (+35 more)

### Community 5 - "Community 5"
Cohesion: 0.04
Nodes (38): AuthorityBridge, _changed(), _check_management(), _check_mutation(), _check_node_addresses(), _check_service_ids(), _content(), _in() (+30 more)

### Community 6 - "Community 6"
Cohesion: 0.05
Nodes (38): CaptureRow, FieldRow, _hexdump(), _render(), ShowCaptureInput, _tree_lines(), _address(), DataIdInput (+30 more)

### Community 7 - "Community 7"
Cohesion: 0.04
Nodes (28): CaptureConfig, CaptureView, check_usm_user(), GlobalConfig, GlobalView, LoggingConfig, LoggingView, ServiceHostConfig (+20 more)

### Community 8 - "Community 8"
Cohesion: 0.05
Nodes (6): TestNodeAccessList, TestPromoteSelf, NodeAccessList, NodeRole, QuorumManager, promote_self()

### Community 9 - "Community 9"
Cohesion: 0.06
Nodes (28): AgreementKey, CryptoError, hkdf(), open_sealed(), seal(), Fragment, _key(), parse_fragment() (+20 more)

### Community 10 - "Community 10"
Cohesion: 0.07
Nodes (30): load_view(), role_text(), _version(), Value, _c32(), _c64(), Host, ticks() (+22 more)

### Community 12 - "Community 12"
Cohesion: 0.06
Nodes (8): to_text(), _NodeSpContext, CatalogService, Peer, _Pending, SpContext, SpEngine, Payload

### Community 13 - "Community 13"
Cohesion: 0.10
Nodes (19): import_signed(), _permille(), decode_mutations(), parse_ack(), parse_error(), parse_fragment_ack(), read_list(), _read_roles() (+11 more)

### Community 14 - "Community 14"
Cohesion: 0.09
Nodes (13): _error(), _loop_time(), NcpHandlers, ask(), _ok(), ack_body(), Command, error_body() (+5 more)

### Community 15 - "Community 15"
Cohesion: 0.07
Nodes (40): LogRecord, RecordType, assign_record(), Assignment, balance_record(), operator_record(), release_record(), standby_record() (+32 more)

### Community 17 - "Community 17"
Cohesion: 0.06
Nodes (13): service_of(), unpack(), NearestServices, NndpHooks, NndpService, _Protocol, Received, ServiceEntry (+5 more)

### Community 18 - "Community 18"
Cohesion: 0.05
Nodes (14): TestGetNqtRequest, TestRequestEmergency, TestRequestHelp, TestRequestSnapshotRequest, TestRequestSnapshotResponse, GetNqtRequest, GetStatusRequest, RequestEmergencyRequest (+6 more)

### Community 19 - "Community 19"
Cohesion: 0.07
Nodes (22): _choices(), completions(), _dump(), Fleet, is_complete(), _matches(), _matches_node(), _name() (+14 more)

### Community 20 - "Community 20"
Cohesion: 0.06
Nodes (27): Authority, now_ms(), test_only_one_founder_token_per_usd(), test_retired_service_id_waits_an_hour(), _admit(), _expired_founder_token(), _forget(), _node() (+19 more)

### Community 21 - "Community 21"
Cohesion: 0.05
Nodes (34): _balance_here(), balance_rows(), _balance_text(), BalanceRow, catalog_rows(), CatalogRow, exposure_rows(), _exposure_text() (+26 more)

### Community 22 - "Community 22"
Cohesion: 0.07
Nodes (16): TestGetNqtResponse, _err(), _make_daemon(), _ok(), TestBootstrap, TestJoin, TestStoreEndorsement, TestSyncNqtFrom (+8 more)

### Community 23 - "Community 23"
Cohesion: 0.07
Nodes (7): TestEd25519Pair, _make_hia_packet(), TestOnPeerDiscovered, TestHereIAmPacket, TestNndpListenerProtocol, _on_peer_discovered(), _NndpListenerProtocol

### Community 24 - "Community 24"
Cohesion: 0.07
Nodes (5): from_text(), pack(), useful_transmutation_time(), _link_rate(), is_retired()

### Community 25 - "Community 25"
Cohesion: 0.05
Nodes (11): TestCloseStreamWriter, TestResultAll, TestService, TestServiceType, TestWebState, UnifiedSystemCluster, close_stream_writer(), configure() (+3 more)

### Community 26 - "Community 26"
Cohesion: 0.09
Nodes (4): _PendingSnapshot, Raft, test_a_snapshot_without_owners_is_still_read(), test_raft_snapshot_pages_wait_for_all()

### Community 27 - "Community 27"
Cohesion: 0.07
Nodes (12): SnmpConfig, AgentStats, _Protocol, _Request, SnmpAgent, oid_text(), service_name_oid(), service_owner_oid() (+4 more)

### Community 28 - "Community 28"
Cohesion: 0.07
Nodes (14): _ipv4_or_empty(), system_routes(), Flow, FlowTable, reverse(), build(), checksum(), decapsulate_ecn() (+6 more)

### Community 29 - "Community 29"
Cohesion: 0.08
Nodes (21): Advert, advert(), gratuitous_arp(), is_valid(), SigningKey, check_datagram(), HereIAm, frame() (+13 more)

### Community 30 - "Community 30"
Cohesion: 0.05
Nodes (14): _generated_ulid(), Role, _ulid_or_empty(), BootstrapConfig, BootstrapView, TrustAnchorConfig, TrustAnchorView, MutationView (+6 more)

### Community 31 - "Community 31"
Cohesion: 0.07
Nodes (24): _attached_files(), names(), _service_file(), Balance, check_file_name(), visit(), Exposure, _parse_balance() (+16 more)

### Community 32 - "Community 32"
Cohesion: 0.07
Nodes (16): reset_web_confirmation(), web_confirmation(), WebConfirmation, _answers(), attach(), available(), ControlClient, ControlServer (+8 more)

### Community 33 - "Community 33"
Cohesion: 0.06
Nodes (3): TestNode, TestUnifiedSystemDomain, Node

### Community 34 - "Community 34"
Cohesion: 0.08
Nodes (15): BalanceHost, _Held, _knob(), Plan, ruleset(), Served, FakeSystem, test_a_refused_vip_is_reported_and_retried() (+7 more)

### Community 35 - "Community 35"
Cohesion: 0.09
Nodes (23): _parse_pdu(), _pdu(), build(), _varbind(), BerError, children(), decode_int(), decode_oid() (+15 more)

### Community 36 - "Community 36"
Cohesion: 0.08
Nodes (5): TestNodeQuorumTable, TestOnPromotionAnnouncedFn, NodeQuorumTable, NqtEntry, on_promotion_announced()

### Community 37 - "Community 37"
Cohesion: 0.07
Nodes (27): _router(), _run(), test_authority_commit_signs_and_others_refuse(), test_configuration_is_committed_saved_and_shown(), test_data_id_commands(), test_incoherent_usd_is_refused_inside_the_node(), test_local_console_keys(), press() (+19 more)

### Community 38 - "Community 38"
Cohesion: 0.10
Nodes (8): _make_frame(), _make_packet(), TestRevokeEndorsementHandler, format_ncp_cmd_for_log(), NcpFrame, _error_response(), _make_response(), NcpCommandHandler

### Community 39 - "Community 39"
Cohesion: 0.06
Nodes (14): keypair(), nndp_service(), TestNndpService, TestGetResourceUsage, _get_resource_usage(), _init_servers(), _ServerComponents, _build_nrt_candidates() (+6 more)

### Community 40 - "Community 40"
Cohesion: 0.08
Nodes (11): _err(), _make_qm(), _ok(), TestAnnouncePromotionFn, TestHasLiveRole, TestLivePeerAddresses, TestOnPromotionAnnounced, TestQuorumManagerInit (+3 more)

### Community 41 - "Community 41"
Cohesion: 0.04
Nodes (44): bootstrap, ctl_socket, keys_file, nndp_ttl, node, address, role, ports (+36 more)

### Community 42 - "Community 42"
Cohesion: 0.08
Nodes (20): MutationConfig, ServiceConfig, _authority_node(), _commit(), test_a_deleted_mutation_is_retired_and_its_hosts_unbuild(), test_a_node_without_the_key_accepts_service_files_it_cannot_see(), test_an_exposed_service_gets_its_port_peers_and_probe(), test_area_containing_a_node_address_refused() (+12 more)

### Community 43 - "Community 43"
Cohesion: 0.09
Nodes (8): fragment_ack_body(), _Assembly, _Completed, NcpTransport, ticker(), _Outgoing, RateLimiter, test_rate_limiter_window_and_bound()

### Community 44 - "Community 44"
Cohesion: 0.09
Nodes (24): _agent(), _fake(), _NoNode, _request(), _response(), _run(), _State, test_engine_boots_count_up_and_follow_the_engine_id() (+16 more)

### Community 45 - "Community 45"
Cohesion: 0.07
Nodes (5): TestNodeIdentityTable, _CoreComponents, _init_core(), NitEntry, NodeIdentityTable

### Community 46 - "Community 46"
Cohesion: 0.06
Nodes (3): TestNodeDaemonInit, TestNodeDaemonPeerDiscovery, NodeDaemon

### Community 47 - "Community 47"
Cohesion: 0.07
Nodes (12): _render(), show_configuration(), show_running_config(), show_startup_config(), write_erase(), write_memory(), Runtime, _Node (+4 more)

### Community 48 - "Community 48"
Cohesion: 0.11
Nodes (5): TestCtlServer, _make_snapshot(), TestCtlServer, TestCtlServerTCP, CtlServer

### Community 49 - "Community 49"
Cohesion: 0.08
Nodes (14): TestFormatExpiry, TestPrintNqt, TestPrintNrl, TestPrintNrt, TestRow, _exchange(), _format_expiry(), get_status() (+6 more)

### Community 51 - "Community 51"
Cohesion: 0.07
Nodes (7): _facility_of_logger(), LogBuffer, _mnemonic(), Severity, SyslogMessage, test_logbuffer_formats_like_ios(), test_logbuffer_keeps_only_buffered_level()

### Community 52 - "Community 52"
Cohesion: 0.11
Nodes (4): TestRequestApproval, _make_frame(), TestNcpCommandHandler, RequestApprovalRequest

### Community 53 - "Community 53"
Cohesion: 0.08
Nodes (12): ServiceAreaConfig, ServiceAreaView, UscConfig, UscView, UsdConfig, UsdView, check_cidr(), _authority_node() (+4 more)

### Community 54 - "Community 54"
Cohesion: 0.11
Nodes (9): TestCheckDistanceResponse, _err(), _make_nrt_daemon(), _ok(), TestUpdateNrtForPeer, TestUpdateReferenceNodes, _update_nrt_for_peer(), _update_reference_nodes() (+1 more)

### Community 55 - "Community 55"
Cohesion: 0.12
Nodes (18): Item, _Cursor, _ids(), _ncp_body(), _ncp_response(), _object(), _req_balance(), _req_balance_standby() (+10 more)

### Community 56 - "Community 56"
Cohesion: 0.08
Nodes (7): LinuxTun, Memberships, MemoryTun, open_tun(), _run(), _set_interface_knob(), WintunTun

### Community 57 - "Community 57"
Cohesion: 0.09
Nodes (5): TestDistanceCalculator, TestResourceUsage, DistanceCalculator, DistanceResult, ResourceUsage

### Community 58 - "Community 58"
Cohesion: 0.08
Nodes (12): show_version(), dev_address(), main(), default_interface(), _run(), _nft(), cpu_model(), date_and_time() (+4 more)

### Community 59 - "Community 59"
Cohesion: 0.08
Nodes (6): offered(), remote_line(), _key_bindings(), _operator(), _OperatorCompleter, UsmdShell

### Community 60 - "Community 60"
Cohesion: 0.09
Nodes (10): dependency_order(), ServiceRunner, ServiceSpec, _spec(), test_no_sp_address_refuses_build_update_and_health(), test_only_instance_addresses_make_identifiers(), test_other_uuids_are_not_data_identifiers(), test_postgresql_text_sets_the_prefix_and_refuses_odd_database_names() (+2 more)

### Community 61 - "Community 61"
Cohesion: 0.14
Nodes (22): Dissection, _command(), _command_text(), dissect_ncp(), dissect_ncp_fragment(), dissect_nndp(), dissect_sp(), _enum_name() (+14 more)

### Community 62 - "Community 62"
Cohesion: 0.09
Nodes (8): build(), check_digest(), _des(), Engine, in_time_window(), Message, User, UsmError

### Community 63 - "Community 63"
Cohesion: 0.11
Nodes (13): dashboard(), download_catalog_mutation_yaml(), download_node_mutation_yaml(), index(), _is_authenticated(), login_required(), login_required_sync(), wrapper() (+5 more)

### Community 64 - "Community 64"
Cohesion: 0.10
Nodes (11): ReplayWindow, Session, _handshake(), _pair(), test_both_sides_derive_mirrored_keys(), test_data_frames_keepalive_broadcast_and_replay(), test_initiation_for_another_responder_does_not_open(), test_replay_window_accepts_out_of_order_inside_2048() (+3 more)

### Community 65 - "Community 65"
Cohesion: 0.09
Nodes (7): CreationToken, EndorsementPacket, OperateRequest, _roles(), answer(), Writer, test_operate_request_round_trip_and_reserved_flags()

### Community 66 - "Community 66"
Cohesion: 0.10
Nodes (6): TestRequestVoteRequest, TestRequestVoteResponse, TestRequestVoteFn, RequestVoteRequest, RequestVoteResponse, request_vote()

### Community 67 - "Community 67"
Cohesion: 0.10
Nodes (3): TestServiceCommand, TestServiceYamlParser, ServiceCommand

### Community 68 - "Community 68"
Cohesion: 0.11
Nodes (14): Clock, Ctx, _pair(), pump(), test_abandoned_handshake_makes_peer_ineligible(), test_area_isolation_and_unknown_destination_are_dropped(), test_broadcast_reaches_mutation_members_once(), test_df_packet_above_mtu_gets_frag_needed() (+6 more)

### Community 69 - "Community 69"
Cohesion: 0.11
Nodes (14): banner(), dev_state(), found(), join_with_shared_authority(), prepare_dev(), _roles(), _set(), _usdn() (+6 more)

### Community 70 - "Community 70"
Cohesion: 0.09
Nodes (17): clear_sp_flows(), DeclaredState, execute_node_state(), ParameterRow, parse_state(), show_ncp(), show_ncp_commands(), show_ncp_errors() (+9 more)

### Community 72 - "Community 72"
Cohesion: 0.11
Nodes (3): PageResponse, _TokenAuthenticator, WebRouter

### Community 73 - "Community 73"
Cohesion: 0.14
Nodes (10): show_capture(), _compare(), compile_filter(), _equal(), FilterError, _Literal, _Parser, register() (+2 more)

### Community 74 - "Community 74"
Cohesion: 0.06
Nodes (30): balance, mode, port, vip, vlan, build, command, timeout (+22 more)

### Community 75 - "Community 75"
Cohesion: 0.13
Nodes (4): _make_response_bytes(), TestNcpClient, _send_inform_reference_node(), NcpClient

### Community 76 - "Community 76"
Cohesion: 0.16
Nodes (22): EmergencyInput, EmergencyReason, execute_authority_keygen(), execute_authority_token_create(), execute_distance_measure(), execute_management_id_request(), execute_node_admission(), execute_node_emergency() (+14 more)

### Community 77 - "Community 77"
Cohesion: 0.13
Nodes (18): clear_exclusions(), ClearExclusion, execute_nit_locate(), LocateInput, NalRow, NelRow, nit_rows(), NitRow (+10 more)

### Community 79 - "Community 79"
Cohesion: 0.14
Nodes (6): System, _Held, ManagementHost, Plan, test_a_failure_is_reported_then_retried_and_a_crash_is_cleaned_up(), test_holder_takes_and_releases_the_address_on_its_vlan()

### Community 80 - "Community 80"
Cohesion: 0.15
Nodes (3): TestNodeReferenceTable, _make_daemon(), NodeReferenceTable

### Community 81 - "Community 81"
Cohesion: 0.10
Nodes (6): choose(), distance(), Measure, reselect(), sample(), parameter()

### Community 82 - "Community 82"
Cohesion: 0.12
Nodes (11): PacketCapture, _capture_of(), _hia(), _numbers(), test_display_filters_follow_wireshark(), test_nndp_dissector_names_every_field(), test_ring_is_bounded_and_wakes_waiters(), scenario() (+3 more)

### Community 83 - "Community 83"
Cohesion: 0.11
Nodes (8): service_id_valid(), check_address(), DataId, DataIdGenerator, decode(), encode(), postgresql(), prefix()

### Community 84 - "Community 84"
Cohesion: 0.12
Nodes (7): ExposureTable, public_port(), Rule, ruleset(), test_rules_are_applied_once_and_a_refusal_is_kept(), test_the_port_is_60000_plus_the_service_id(), test_the_table_is_replaced_at_once_and_removed_when_empty()

### Community 85 - "Community 85"
Cohesion: 0.13
Nodes (8): TestHeartbeatLoop, _run(), _run(), _run(), _run(), _run(), _run(), _heartbeat_loop()

### Community 86 - "Community 86"
Cohesion: 0.09
Nodes (4): fetch(), self_signed_certificate(), _Transport, WebServer

### Community 87 - "Community 87"
Cohesion: 0.12
Nodes (6): NcpConfig, NcpView, NndpConfig, NndpView, SpConfig, SpView

### Community 88 - "Community 88"
Cohesion: 0.11
Nodes (17): _close(), _pair(), Peer, test_duplicate_request_answered_from_cache(), scenario(), test_multi_fragment_request_is_acknowledged(), scenario(), test_reply_x25519_hook_answers_unknown_requester() (+9 more)

### Community 89 - "Community 89"
Cohesion: 0.16
Nodes (10): after_commit(), apply(), _field(), _kind(), lines_for(), _plain(), _quote(), schema() (+2 more)

### Community 90 - "Community 90"
Cohesion: 0.15
Nodes (11): dump(), _non_empty(), parse(), _plain(), _role(), _set(), _tree(), _tree_loaded() (+3 more)

### Community 91 - "Community 91"
Cohesion: 0.15
Nodes (6): _make_qm(), TestOnPromotionAnnounced, TestQuorumManagerAccessors, TestQuorumManagerConstruction, TestQuorumManagerLiveness, TestShouldGrantVote

### Community 93 - "Community 93"
Cohesion: 0.12
Nodes (5): ConfigStore, migrate(), _factory(), _factory(), _factory()

### Community 94 - "Community 94"
Cohesion: 0.13
Nodes (13): buckets(), dr_ruleset(), _advert(), _peer(), _standby(), test_advertisements_are_checked(), test_buckets_are_order_free_and_a_leaving_node_moves_only_its_own(), test_the_holder_advertises_to_the_other_of_the_pair() (+5 more)

### Community 97 - "Community 97"
Cohesion: 0.13
Nodes (4): TestQuorumOptions, TestShouldGrantVoteFn, QuorumOptions, should_grant_vote()

### Community 98 - "Community 98"
Cohesion: 0.14
Nodes (6): _make_ok_response(), TestRevokeOnShutdown, fake_send(), fake_send(), fake_send(), fake_send()

### Community 99 - "Community 99"
Cohesion: 0.13
Nodes (6): _build_parser(), main(), _run_daemon(), _run_daemon_unix(), _run_daemon_windows(), _run_status()

### Community 100 - "Community 100"
Cohesion: 0.16
Nodes (5): listen(), log(), main(), push(), send()

### Community 101 - "Community 101"
Cohesion: 0.27
Nodes (19): check(), clone(), find_primary(), follow(), init_primary(), is_primary(), log(), lower_address() (+11 more)

### Community 102 - "Community 102"
Cohesion: 0.10
Nodes (20): balance, mode, port, vip, vlan, build, command, check_health (+12 more)

### Community 103 - "Community 103"
Cohesion: 0.17
Nodes (3): UsmdConfirmPrompt, ShellFactory, _run_commands()

### Community 105 - "Community 105"
Cohesion: 0.15
Nodes (3): NodeRecord, Entry, NodeTable

### Community 106 - "Community 106"
Cohesion: 0.20
Nodes (3): TestPrintStatus, TestPrintStatus, print_status()

### Community 107 - "Community 107"
Cohesion: 0.14
Nodes (8): TestExtractPromotions, collect_all_nodes(), _ensure_mutation_fields(), extract_promotions(), api_nodes(), api_stream(), event_generator(), _node_snapshot_json_safe()

### Community 108 - "Community 108"
Cohesion: 0.17
Nodes (3): TestUnifiedSystemCluster, TestUSCConfig, USCConfig

### Community 110 - "Community 110"
Cohesion: 0.15
Nodes (8): TestNcpCommandId, NcpCommandId, _error_response(), handle_check_distance(), handle_inform_reference_node(), handle_request_approval(), handle_revoke_endorsement(), _make_response()

### Community 111 - "Community 111"
Cohesion: 0.16
Nodes (3): StoredToken, TokenStore, _factory()

### Community 112 - "Community 112"
Cohesion: 0.14
Nodes (3): LoadMonitor, LoadSample, LocalSettings

### Community 114 - "Community 114"
Cohesion: 0.17
Nodes (4): TestNrlEntry, TestNrtEntry, NrlEntry, NrtEntry

### Community 119 - "Community 119"
Cohesion: 0.16
Nodes (8): _named(), show_clock(), show_load(), show_node(), show_node_events(), show_node_states(), state_text(), format_duration()

### Community 120 - "Community 120"
Cohesion: 0.12
Nodes (16): build, command, timeout, check_health, command, timeout, emergency, action (+8 more)

### Community 121 - "Community 121"
Cohesion: 0.15
Nodes (7): _check_anchors(), roles_of(), Role, role_allows(), Nal, test_renewal_is_due_past_half_the_validity(), test_roles_add_up_and_every_node_is_an_executor()

### Community 124 - "Community 124"
Cohesion: 0.15
Nodes (6): catalog(), _data(), _inputs(), run(), _segments(), ShowError

### Community 127 - "Community 127"
Cohesion: 0.22
Nodes (8): _add_text(), main(), _name(), _pip(), _platforms(), _project(), _requirements(), _standalone_python()

### Community 129 - "Community 129"
Cohesion: 0.28
Nodes (15): esc(), hexBytes(), mount(), api(), append(), loadFieldNames(), loop(), restart() (+7 more)

### Community 130 - "Community 130"
Cohesion: 0.23
Nodes (3): TestGetStatus, GetStatusResponse, NodeStatus

### Community 132 - "Community 132"
Cohesion: 0.14
Nodes (3): Packet, _split(), _wake()

### Community 134 - "Community 134"
Cohesion: 0.22
Nodes (3): TestFormatUptime, TestFormatUptime, _format_uptime()

### Community 136 - "Community 136"
Cohesion: 0.14
Nodes (13): build, command, check_health, command, dependencies, emergency, action, name (+5 more)

### Community 137 - "Community 137"
Cohesion: 0.23
Nodes (3): TestBar, TestBar, _bar()

### Community 139 - "Community 139"
Cohesion: 0.21
Nodes (4): TestGetStateReason, TestInvalidateSnapshotCache, _get_state_reason(), invalidate_snapshot_cache()

### Community 143 - "Community 143"
Cohesion: 0.17
Nodes (3): create_protocol(), run_server(), NCPProtocol

### Community 148 - "Community 148"
Cohesion: 0.19
Nodes (4): TestComputeReferenceNames, _collect_sticky(), _compute_reference_names(), _run_preemption()

### Community 154 - "Community 154"
Cohesion: 0.17
Nodes (4): test_dev_addresses(), test_readable_names_become_labels(), test_spec_roles_are_kept(), test_unknown_role_is_refused()

### Community 164 - "Community 164"
Cohesion: 0.22
Nodes (4): clear_capture(), show_capture_fields(), show_capture_statistics(), field_names()

### Community 168 - "Community 168"
Cohesion: 0.28
Nodes (3): TestDynamicTransmutation, dynamic_service_effective_reference_load(), dynamic_transmutation_delay_scale()

### Community 172 - "Community 172"
Cohesion: 0.52
Nodes (6): die(), info(), python_ok(), bundle-install.sh script, success(), warn()

### Community 173 - "Community 173"
Cohesion: 0.52
Nodes (6): die(), info(), python_ok(), install.sh script, success(), warn()

### Community 177 - "Community 177"
Cohesion: 0.67
Nodes (5): check(), db.sh script, start(), stop(), stop_replicator()

### Community 178 - "Community 178"
Cohesion: 0.53
Nodes (3): connect(), main(), stamp()

### Community 179 - "Community 179"
Cohesion: 0.60
Nodes (5): die(), info(), uninstall.sh script, success(), warn()

## Knowledge Gaps
- **1 isolated node(s):** `USMD-RDSH`
  These have ≤1 connection - possible missing edges. (Counts symbols only; 2327 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **113 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Node` connect `Community 16` to `Community 4`, `Community 5`, `Community 9`, `Community 10`, `Community 11`, `Community 12`, `Community 13`, `Community 14`, `Community 15`, `Community 17`, `Community 19`, `Community 20`, `Community 150`, `Community 24`, `Community 26`, `Community 29`, `Community 34`, `Community 37`, `Community 42`, `Community 43`, `Community 47`, `Community 53`, `Community 60`, `Community 65`, `Community 69`, `Community 79`, `Community 81`, `Community 84`, `Community 94`, `Community 105`, `Community 112`, `Community 113`, `Community 117`, `Community 121`, `Community 122`, `Community 123`?**
  _High betweenness centrality (0.088) - this node is a cross-community bridge._
- **Are the 60 inferred relationships involving `Node` (e.g. with `Authority` and `BalanceHost`) actually correct?**
  _`Node` has 60 INFERRED edges - model-reasoned connections that need verification._
- **What connects `USMD-RDSH` to the rest of the system?**
  _1 weakly-connected nodes found - possible missing edges._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.01567710147812671 - nodes in this community are weakly interconnected._
- **Why does `now_ms()` connect `Community 20` to `Community 1`, `Community 4`, `Community 5`, `Community 6`, `Community 133`, `Community 9`, `Community 11`, `Community 13`, `Community 14`, `Community 16`, `Community 17`, `Community 21`, `Community 24`, `Community 29`, `Community 43`, `Community 77`, `Community 82`, `Community 94`, `Community 121`?**
  _High betweenness centrality (0.039) - this node is a cross-community bridge._
- **Are the 55 inferred relationships involving `Result` (e.g. with `TestResultAll` and `TestResultErr`) actually correct?**
  _`Result` has 55 INFERRED edges - model-reasoned connections that need verification._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.029441284710605555 - nodes in this community are weakly interconnected._