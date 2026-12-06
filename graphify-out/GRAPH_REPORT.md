# Graph Report - USMD-RDSH  (2026-12-06)

## Corpus Check
- 293 files · ~320,131 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 12 file(s) not represented in the graph (top: (none) 8, .env 2, .lock 1)

## Summary
- 6552 nodes · 17276 edges · 238 communities (147 shown, 91 thin omitted)
- Extraction: 86% EXTRACTED · 14% INFERRED · 0% AMBIGUOUS · INFERRED: 2394 edges (avg confidence: 0.91)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `583403a6`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Error
- runtime.py
- TestNcpCommandHandler
- test_authority_services.py
- test_snmp.py
- .generate
- MutationCatalog
- time
- Raft
- Service
- time
- handshake.py
- Reader
- test_coverage_utils.py
- test_ncp02_transport.py
- node/nndp.py
- BitDecoder
- operate.py
- NcpHandlers
- actions/catalog.py
- Result
- Value
- actions/tables.py
- NodeDaemon
- Writer
- SnmpAgent
- IPv4
- test_control.py
- table
- NodeQuorumTable
- control.py
- engine.py
- buckets
- X25519Pair
- .register
- test_cli.py
- NcpVersion
- collect_all_nodes
- .generate
- snmp
- SigningKey
- NcpTransport
- Value
- UsdProperties
- actions/domain.py
- CtlServer
- test_coverage_ctl.py
- usmd_rdsh/node/node.py
- test_ephemeral.py
- node/services.py
- AuthorityBridge
- AnnouncePromotionRequest
- dissect.py
- NodeRole
- TestDistanceCalculator
- actions/ephemeral.py
- _normalize_nrt_rows
- ServiceSpec
- NodeReferenceList
- build
- views.py
- FilterError
- test_balance.py
- startup.py
- .parse
- os
- MutationProperties
- parse
- TestNodeEndorsementList
- WebRouter
- ephemeral.js
- pg.yaml
- FakeSystem
- node_ops.py
- .call
- .service_environment
- management.py
- GetStatusResponse
- config_forms.py
- test_capture.py
- data_ids.py
- exposure.py
- show_node
- usmd_rdsh/web/server.py
- BaseModel
- Ed25519Pair
- NcpTimeout
- yaml_config.py
- QuorumManager
- NodeReferenceTable
- Node
- actions/capture.py
- UsmdShell
- HereIAmPacket
- ShellFactory
- BitVec
- CpuSampler
- threading
- pg.sh
- echo.yaml
- TokenStore
- .decode
- test_sp01_engine.py
- print_status
- dissect_nndp
- TestUnifiedSystemCluster
- mutation/__init__.py
- Result
- NcpCommandHandler
- LoadMonitor
- _build_inactive_stub
- NcpFrame
- shell.py
- ber.py
- EphemeralHost
- subprocess
- db.yaml
- Remote
- RequestVoteRequest
- AeadCipher
- _NodeSpContext
- test_operate.py
- package.py
- NcpConfig
- mount
- now_ms
- TestEdbParser
- MutationProperties
- State
- _format_uptime
- agent.py
- fake.yaml
- _bar
- demo-vip/client.py
- .start
- ServiceAreaView
- _compute_reference_names
- UsdConfig
- _get_interface_broadcasts
- TestBuildParser
- MutationView
- NcpServer
- TestNodeDaemonSnapshot
- ipaddress
- LogBuffer
- system.py
- VlanLinks
- distance.py
- TestNodeRole
- NcpCommandId
- _make_daemon
- TestNodeState
- ed25519/__init__.py
- overview.py
- NCPPacket
- RequestEmergencyRequest
- .from_bytes
- codec.py
- _OperatorCompleter
- _format_reference_load_for_log
- test_coverage_web.py
- test_yaml_config.py
- MountService
- run_line
- ._answer
- resolve_node_snapshot
- bundle-install.sh
- install.sh
- version.py
- _ResultCollector
- _ResultCollector
- db.sh
- neighbor_rows
- uninstall.sh
- BootstrapConfig
- should_grant_vote
- tun.py
- TestResultErr
- TestResultOk
- Yaml12Loader
- TestResultHideReveal
- AdvertKeeper
- test_topology.py
- TestLogRefChange
- NalView
- RequestSnapshotResponse
- TestService
- node/crypto.py
- ServiceType
- kpt.py
- ServiceCommand
- AnnouncePromotionResponse
- close_writer
- test_transmutation_dynamic.py
- Severity
- ReplayWindow
- nndp_ports
- Plan
- parameter
- TestNcpCommandId
- TlsMode
- _Refusing
- USMD-RDSH
- sys

## God Nodes (most connected - your core abstractions)
1. `Node` - 254 edges
2. `Result` - 142 edges
3. `Reader` - 120 edges
4. `WireError` - 108 edges
5. `Writer` - 93 edges
6. `Node` - 89 edges
7. `ErrorKind` - 84 edges
8. `State` - 83 edges
9. `SigningKey` - 82 edges
10. `NodeState` - 82 edges

## Surprising Connections (you probably didn't know these)
- `test_cli_prefix_length_matches_the_wire()` --uses--> `ServiceAreaConfig`  [INFERRED]
  tests/test_authority_services.py → src/usmd_rdsh/cli/views/domain.py
- `_router()` --uses--> `WebRouter`  [INFERRED]
  tests/test_cli.py → src/usmd_rdsh/web/server.py
- `test_web_page_checks_signs_runs_and_deploys()` --uses--> `WebRouter`  [INFERRED]
  tests/test_ephemeral.py → src/usmd_rdsh/web/server.py
- `_factory()` --calls--> `ShellFactory`  [INFERRED]
  tests/test_cli.py → src/usmd_rdsh/cli/shell.py
- `test_logbuffer_formats_like_ios()` --calls--> `LogBuffer`  [INFERRED]
  tests/test_cli.py → src/usmd_rdsh/cli/logbuffer.py

## Import Cycles
- 5-file cycle: `src/usmd_rdsh/cli/runtime.py -> src/usmd_rdsh/cli/store.py -> src/usmd_rdsh/cli/yaml_config.py -> src/usmd_rdsh/cli/views/__init__.py -> src/usmd_rdsh/cli/views/system.py -> src/usmd_rdsh/cli/runtime.py`

## Communities (238 total, 91 thin omitted)

### Community 0 - "Error"
Cohesion: 0.04
Nodes (17): BitOrder, Lsb, Msb, reverse_bit_order(), Frame, FrameEncoder, EventDecoder, EventEncoder (+9 more)

### Community 1 - "runtime.py"
Cohesion: 0.06
Nodes (21): _job_output(), _show_output(), NearestRow, NeighborRow, _named(), _named(), _print(), show_topology() (+13 more)

### Community 3 - "test_authority_services.py"
Cohesion: 0.06
Nodes (24): MutationConfig, PreparationConfig, ServiceConfig, _authority_node(), _commit(), test_a_deleted_mutation_is_retired_and_its_hosts_unbuild(), test_a_node_without_the_key_accepts_service_files_it_cannot_see(), test_an_exposed_service_gets_its_port_peers_and_probe() (+16 more)

### Community 5 - "test_snmp.py"
Cohesion: 0.08
Nodes (25): show_snmp(), _agent(), _fake(), _NoNode, _request(), _response(), _run(), _State (+17 more)

### Community 7 - "MutationCatalog"
Cohesion: 0.13
Nodes (4): TestMutationCatalog, _CatalogEntry, MutationCatalog, MutationSummary

### Community 8 - "time"
Cohesion: 0.02
Nodes (27): _make_daemon(), TestHeartbeatLoop, _run(), _run(), _run(), _run(), _run(), _run() (+19 more)

### Community 9 - "Raft"
Cohesion: 0.11
Nodes (3): Raft, test_a_snapshot_without_owners_is_still_read(), test_raft_snapshot_pages_wait_for_all()

### Community 10 - "Service"
Cohesion: 0.11
Nodes (9): TestServiceLifecycleRunner, runner(), TestServiceUpdateFlow, runner(), local_mutation_apply_branch(), LifecyclePhase, ServiceLifecycleRunner, Service (+1 more)

### Community 11 - "time"
Cohesion: 0.02
Nodes (40): TestCheckDistanceRequest, TestCheckDistanceResponse, TestGetNqtRequest, TestGetNqtResponse, TestInformReferenceNodeRequest, TestRequestApproval, TestRequestSnapshotRequest, TestRevokeEndorsement (+32 more)

### Community 12 - "handshake.py"
Cohesion: 0.08
Nodes (20): AgreementKey, CryptoError, hkdf(), open_sealed(), seal_message(), build_initiation(), build_response(), Initiation (+12 more)

### Community 13 - "Reader"
Cohesion: 0.11
Nodes (17): import_signed(), _permille(), decode_mutations(), parse_ack(), parse_error(), parse_fragment_ack(), read_ids(), read_list() (+9 more)

### Community 14 - "test_coverage_utils.py"
Cohesion: 0.09
Nodes (6): TestCloseStreamWriter, TestResultAll, TestWebState, close_stream_writer(), configure(), WebState

### Community 15 - "test_ncp02_transport.py"
Cohesion: 0.05
Nodes (47): LogRecord, RecordType, assign_record(), Assignment, balance_record(), operator_record(), _PendingSnapshot, release_record() (+39 more)

### Community 17 - "node/nndp.py"
Cohesion: 0.07
Nodes (11): service_of(), NearestServices, NndpHooks, NndpService, _Protocol, ServiceEntry, VectorEntry, test_one_sender_cannot_fill_the_table() (+3 more)

### Community 19 - "operate.py"
Cohesion: 0.09
Nodes (17): resolve_targets(), _dump(), Fleet, is_complete(), _matches(), _matches_node(), _name(), node_rows() (+9 more)

### Community 20 - "NcpHandlers"
Cohesion: 0.09
Nodes (11): _error(), _loop_time(), NcpHandlers, ask(), _ok(), ack_body(), Command, ErrorCode (+3 more)

### Community 21 - "actions/catalog.py"
Cohesion: 0.07
Nodes (25): _balance_here(), balance_rows(), _balance_text(), BalanceRow, catalog_rows(), CatalogRow, exposure_rows(), _exposure_text() (+17 more)

### Community 22 - "Result"
Cohesion: 0.03
Nodes (23): RaftState, TestRequestHelp, ed_keypair(), handler(), usd_config(), ed_keypair(), _make_err_response(), mock_daemon() (+15 more)

### Community 23 - "Value"
Cohesion: 0.08
Nodes (13): _c32(), _c64(), cpu_model(), date_and_time(), Host, ticks(), _if_indexes(), IndexMap (+5 more)

### Community 24 - "actions/tables.py"
Cohesion: 0.14
Nodes (16): clear_exclusions(), ClearExclusion, NalRow, NelRow, nit_rows(), NitRow, node_table_rows(), _roles() (+8 more)

### Community 25 - "NodeDaemon"
Cohesion: 0.04
Nodes (15): TestNodeConfig, TestNodeDaemonBootstrap, TestNodeDaemonInit, TestNodeDaemonPeerDiscovery, TestScheduleRejoin, _capture_create_task(), NodeConfig, _run() (+7 more)

### Community 26 - "Writer"
Cohesion: 0.11
Nodes (4): EndorsementPacket, _roles(), answer(), Writer

### Community 27 - "SnmpAgent"
Cohesion: 0.07
Nodes (11): SnmpConfig, UsmUserConfig, _Protocol, _Request, SnmpAgent, service_name_oid(), service_owner_oid(), _free_port() (+3 more)

### Community 28 - "IPv4"
Cohesion: 0.07
Nodes (13): gratuitous_arp(), Flow, FlowTable, reverse(), build(), checksum(), decapsulate_ecn(), fragment() (+5 more)

### Community 29 - "test_control.py"
Cohesion: 0.07
Nodes (17): _render(), show_configuration(), show_running_config(), show_startup_config(), write_memory(), _factory(), _Node, _script() (+9 more)

### Community 30 - "table"
Cohesion: 0.15
Nodes (6): catalog(), _data(), _inputs(), run(), _segments(), ShowError

### Community 31 - "NodeQuorumTable"
Cohesion: 0.07
Nodes (3): TestNodeQuorumTable, TestNqtEntry, NqtEntry

### Community 32 - "control.py"
Cohesion: 0.09
Nodes (13): _answers(), attach(), available(), ControlClient, ControlServer, _lines(), _print(), _print_marked() (+5 more)

### Community 33 - "engine.py"
Cohesion: 0.09
Nodes (14): seal(), data_frame_index(), decode_payload(), encode_payload(), Session, FrameHeader, _handshake(), _pair() (+6 more)

### Community 34 - "buckets"
Cohesion: 0.40
Nodes (4): buckets(), dr_ruleset(), test_buckets_are_order_free_and_a_leaving_node_moves_only_its_own(), test_the_holder_forwards_frames_as_they_are()

### Community 37 - "test_cli.py"
Cohesion: 0.05
Nodes (28): _router(), _run(), test_authority_commit_signs_and_others_refuse(), test_configuration_is_committed_saved_and_shown(), test_console_line_flushes_each_line(), test_data_id_commands(), test_incoherent_usd_is_refused_inside_the_node(), test_local_console_keys() (+20 more)

### Community 39 - "collect_all_nodes"
Cohesion: 0.17
Nodes (6): TestExtractPromotions, extract_promotions(), api_nodes(), api_stream(), event_generator(), _node_snapshot_json_safe()

### Community 40 - ".generate"
Cohesion: 0.05
Nodes (12): TestEd25519Pair, _make_hia_packet(), TestOnPeerDiscovered, TestHereIAmPacket, TestHiaData, _make_qm(), TestHasLiveRole, TestLivePeerAddresses (+4 more)

### Community 41 - "snmp"
Cohesion: 0.04
Nodes (44): bootstrap, ctl_socket, keys_file, nndp_ttl, node, address, role, ports (+36 more)

### Community 42 - "SigningKey"
Cohesion: 0.09
Nodes (28): Advert, advert(), SigningKey, error_body(), check_datagram(), HereIAm, frame(), _hia() (+20 more)

### Community 43 - "NcpTransport"
Cohesion: 0.08
Nodes (11): fragment_ack_body(), _Assembly, _Completed, Fragment, _key(), NcpTransport, ticker(), _Outgoing (+3 more)

### Community 44 - "Value"
Cohesion: 0.13
Nodes (21): Value, _domain(), _engine(), _load(), load_values(), master_of(), member_index(), _members() (+13 more)

### Community 46 - "UsdProperties"
Cohesion: 0.09
Nodes (16): _label(), verify(), Area, CatalogEntry, check_label(), UscProperties, UsdProperties, check_ranges() (+8 more)

### Community 47 - "actions/domain.py"
Cohesion: 0.13
Nodes (15): clear_sp_flows(), DeclaredState, execute_node_state(), ParameterRow, parse_state(), show_ncp(), show_ncp_commands(), show_ncp_errors() (+7 more)

### Community 48 - "CtlServer"
Cohesion: 0.11
Nodes (5): TestCtlServer, _make_snapshot(), TestCtlServer, TestCtlServerTCP, CtlServer

### Community 49 - "test_coverage_ctl.py"
Cohesion: 0.12
Nodes (10): TestFormatExpiry, TestPrintNqt, TestPrintNrl, TestPrintNrt, TestRow, _format_expiry(), _print_nqt(), _print_nrl() (+2 more)

### Community 50 - "usmd_rdsh/node/node.py"
Cohesion: 0.04
Nodes (29): apply_local(), _apply_nal(), _apply_usc_peers(), _check_anchors(), reflect(), roles_of(), _arguments(), _main() (+21 more)

### Community 51 - "test_ephemeral.py"
Cohesion: 0.16
Nodes (18): _authority(), _commit(), _job(), _node(), _py(), test_a_failed_preparation_stops_the_build_and_runs_again(), test_a_mutation_is_prepared_once_before_its_build(), test_a_preparation_needs_a_valid_job_on_the_authority() (+10 more)

### Community 52 - "node/services.py"
Cohesion: 0.05
Nodes (36): _attached_files(), _check_mutation(), _preparation(), _service_file(), attach_contents(), attach_files(), EphemeralError, parse_job() (+28 more)

### Community 53 - "AuthorityBridge"
Cohesion: 0.09
Nodes (11): AuthorityBridge, _changed(), _check_management(), _check_node_addresses(), _check_service_ids(), _content(), _in(), _mutation_differs() (+3 more)

### Community 55 - "dissect.py"
Cohesion: 0.12
Nodes (26): Item, _Cursor, _enum_name(), _hex16(), _ids(), _ncp_body(), _ncp_response(), _object() (+18 more)

### Community 56 - "NodeRole"
Cohesion: 0.02
Nodes (37): TestRequestVoteResponse, TestNodeAccessList, handler_ctx(), _err(), _ok(), TestAnnouncePromotionFn, TestOnPromotionAnnouncedFn, TestPromoteSelf (+29 more)

### Community 57 - "TestDistanceCalculator"
Cohesion: 0.09
Nodes (5): TestDistanceCalculator, TestResourceUsage, DistanceCalculator, DistanceResult, ResourceUsage

### Community 58 - "actions/ephemeral.py"
Cohesion: 0.06
Nodes (41): deploy(), _deploy_output(), DeployInput, execute_ephemeral_deploy(), execute_ephemeral_run(), execute_ephemeral_sign(), load(), _node() (+33 more)

### Community 60 - "ServiceSpec"
Cohesion: 0.11
Nodes (9): ServiceRunner, ServiceSpec, _spec(), test_no_sp_address_refuses_build_update_and_health(), test_only_instance_addresses_make_identifiers(), test_other_uuids_are_not_data_identifiers(), test_postgresql_text_sets_the_prefix_and_refuses_odd_database_names(), test_sequences_get_the_usmd_variables() (+1 more)

### Community 61 - "NodeReferenceList"
Cohesion: 0.11
Nodes (4): TestNodeReferenceList, TestNrlEntry, NodeReferenceList, NrlEntry

### Community 62 - "build"
Cohesion: 0.07
Nodes (16): check_usm_user(), AuthProtocol, build(), check_digest(), _des(), Engine, engine_id_for(), in_time_window() (+8 more)

### Community 63 - "views.py"
Cohesion: 0.11
Nodes (13): dashboard(), download_catalog_mutation_yaml(), download_node_mutation_yaml(), index(), _is_authenticated(), login_required(), login_required_sync(), wrapper() (+5 more)

### Community 64 - "FilterError"
Cohesion: 0.15
Nodes (10): show_capture(), _compare(), compile_filter(), _equal(), FilterError, _Literal, _Parser, register() (+2 more)

### Community 65 - "test_balance.py"
Cohesion: 0.09
Nodes (31): _advert(), _Clock, _master(), _peer(), _standby(), _taken_over(), test_a_direct_return_owner_and_its_hosts(), scenario() (+23 more)

### Community 66 - "startup.py"
Cohesion: 0.18
Nodes (9): dev_state(), found(), join_with_shared_authority(), prepare_dev(), _roles(), _set(), _usdn(), console_line() (+1 more)

### Community 68 - "os"
Cohesion: 0.03
Nodes (22): get_node_properties(), NodeProperties, HereIAmData, MountService, HereIAmReceivedEvent, MountService, test_nndp_packet_send_receive(), payload_provider() (+14 more)

### Community 70 - "parse"
Cohesion: 0.12
Nodes (13): AgentStats, _parse_pdu(), BerError, children(), decode_int(), decode_oid(), decode_value(), read_tlv() (+5 more)

### Community 71 - "TestNodeEndorsementList"
Cohesion: 0.11
Nodes (3): _make_packet(), TestEndorsementPacket, TestNodeEndorsementList

### Community 72 - "WebRouter"
Cohesion: 0.10
Nodes (4): run_form(), PageResponse, _TokenAuthenticator, WebRouter

### Community 73 - "ephemeral.js"
Cohesion: 0.19
Nodes (26): eph, EPH_STATUS, ephActivate(), ephBuild(), ephCheck(), ephDeploy(), ephDrawButtons(), ephDrawCheck() (+18 more)

### Community 74 - "pg.yaml"
Cohesion: 0.06
Nodes (31): balance, mode, port, vip, vlan, build, command, timeout (+23 more)

### Community 75 - "FakeSystem"
Cohesion: 0.12
Nodes (12): BalanceHost, _Held, _knob(), _user(), FakeSystem, test_a_refused_vip_is_reported_and_retried(), test_an_existing_vlan_is_used_and_kept(), test_forwarding_gets_its_value_back() (+4 more)

### Community 76 - "node_ops.py"
Cohesion: 0.16
Nodes (22): EmergencyInput, EmergencyReason, execute_authority_keygen(), execute_authority_token_create(), execute_distance_measure(), execute_management_id_request(), execute_node_admission(), execute_node_emergency() (+14 more)

### Community 79 - "management.py"
Cohesion: 0.13
Nodes (10): ManagementHost, Plan, _user(), _authority_node(), test_a_failure_is_reported_then_retried_and_a_crash_is_cleaned_up(), test_a_sub_interface_that_existed_is_never_deleted(), test_a_vlan_sub_interface_is_shared_with_the_balance_vips(), test_an_address_already_gone_is_released_without_error() (+2 more)

### Community 80 - "GetStatusResponse"
Cohesion: 0.14
Nodes (4): TestGetStatus, GetStatusRequest, GetStatusResponse, NodeStatus

### Community 81 - "config_forms.py"
Cohesion: 0.16
Nodes (10): after_commit(), apply(), _field(), _kind(), lines_for(), _plain(), _quote(), schema() (+2 more)

### Community 82 - "test_capture.py"
Cohesion: 0.09
Nodes (7): Packet, PacketCapture, _split(), _wake(), _capture_of(), _numbers(), test_ring_is_bounded_and_wakes_waiters()

### Community 83 - "data_ids.py"
Cohesion: 0.08
Nodes (19): _address(), DataIdInput, execute_data_id_generate(), GenerateInput, PostgresInput, ServiceInput, show_data_id(), show_data_id_postgresql() (+11 more)

### Community 84 - "exposure.py"
Cohesion: 0.16
Nodes (6): ExposureTable, Rule, ruleset(), test_rules_are_applied_once_and_a_refusal_is_kept(), test_the_port_is_60000_plus_the_service_id(), test_the_table_is_replaced_at_once_and_removed_when_empty()

### Community 85 - "show_node"
Cohesion: 0.08
Nodes (13): write_erase(), load_view(), role_text(), show_clock(), show_load(), show_node(), show_node_events(), show_node_states() (+5 more)

### Community 86 - "usmd_rdsh/web/server.py"
Cohesion: 0.06
Nodes (4): fetch(), self_signed_certificate(), _Transport, WebServer

### Community 87 - "BaseModel"
Cohesion: 0.07
Nodes (12): CaptureConfig, CaptureView, GlobalConfig, GlobalView, LoggingConfig, LoggingView, ServiceHostConfig, ServiceHostView (+4 more)

### Community 88 - "Ed25519Pair"
Cohesion: 0.05
Nodes (12): TestEndorsementFactory, TestEndorsementVerifier, TestGetResourceUsage, TestLoadOrGenerateKeys, _get_resource_usage(), _load_or_generate_keys(), EndorsementPacket, AeadCipher (+4 more)

### Community 89 - "NcpTimeout"
Cohesion: 0.10
Nodes (19): NcpTimeout, _close(), _pair(), Peer, test_duplicate_request_answered_from_cache(), scenario(), test_multi_fragment_request_is_acknowledged(), scenario() (+11 more)

### Community 90 - "yaml_config.py"
Cohesion: 0.18
Nodes (9): dump(), _non_empty(), parse(), _plain(), _role(), _set(), _tree(), _tree_loaded() (+1 more)

### Community 91 - "QuorumManager"
Cohesion: 0.14
Nodes (6): _make_qm(), TestOnPromotionAnnounced, TestQuorumManagerAccessors, TestQuorumManagerConstruction, TestQuorumManagerLiveness, TestShouldGrantVote

### Community 92 - "NodeReferenceTable"
Cohesion: 0.13
Nodes (4): TestNodeReferenceTable, TestNrtEntry, NodeReferenceTable, NrtEntry

### Community 94 - "actions/capture.py"
Cohesion: 0.14
Nodes (10): CaptureRow, clear_capture(), FieldRow, _hexdump(), _render(), show_capture_fields(), show_capture_statistics(), ShowCaptureInput (+2 more)

### Community 95 - "UsmdShell"
Cohesion: 0.13
Nodes (3): remote_line(), _key_bindings(), UsmdShell

### Community 96 - "HereIAmPacket"
Cohesion: 0.13
Nodes (6): keypair(), nndp_service(), TestNndpService, NndpOptions, NndpService, HereIAmPacket

### Community 97 - "ShellFactory"
Cohesion: 0.12
Nodes (7): UsmdConfirmPrompt, banner(), ShellFactory, _run_commands(), request(), _serve(), ready()

### Community 100 - "threading"
Cohesion: 0.19
Nodes (8): main(), listen(), log(), main(), push(), send(), main(), serve()

### Community 101 - "pg.sh"
Cohesion: 0.26
Nodes (21): check(), clone(), find_primary(), follow(), init_primary(), is_primary(), log(), lower_address() (+13 more)

### Community 102 - "echo.yaml"
Cohesion: 0.10
Nodes (20): balance, mode, port, vip, vlan, build, command, check_health (+12 more)

### Community 103 - "TokenStore"
Cohesion: 0.07
Nodes (8): ConfigStore, migrate(), state_directory(), StoredToken, TokenStore, _factory(), _factory(), _factory()

### Community 105 - "test_sp01_engine.py"
Cohesion: 0.22
Nodes (13): Clock, _pair(), pump(), test_abandoned_handshake_makes_peer_ineligible(), test_area_isolation_and_unknown_destination_are_dropped(), test_broadcast_reaches_mutation_members_once(), test_df_packet_above_mtu_gets_frag_needed(), test_duplicate_broadcast_is_written_once() (+5 more)

### Community 106 - "print_status"
Cohesion: 0.20
Nodes (3): TestPrintStatus, TestPrintStatus, print_status()

### Community 107 - "dissect_nndp"
Cohesion: 0.13
Nodes (15): Dissection, _command(), _command_text(), dissect_ncp(), dissect_ncp_fragment(), dissect_nndp(), dissect_sp(), _header() (+7 more)

### Community 108 - "TestUnifiedSystemCluster"
Cohesion: 0.14
Nodes (4): TestUnifiedSystemCluster, TestUSCConfig, UnifiedSystemCluster, USCConfig

### Community 109 - "mutation/__init__.py"
Cohesion: 0.13
Nodes (7): apply_hosting_to_local_node(), compute_hosting_planes(), dynamic_service_names(), dynamics_claimed_by_reference_peers(), peer_claimed_dynamic_names(), static_service_names(), ServiceUpdateOutcome

### Community 110 - "Result"
Cohesion: 0.06
Nodes (6): get_all_usage(), get_cpu_usage(), get_disk_usage(), get_memory_usage(), get_network_usage(), Result

### Community 111 - "NcpCommandHandler"
Cohesion: 0.11
Nodes (3): _make_frame(), TestRevokeEndorsementHandler, NcpCommandHandler

### Community 114 - "NcpFrame"
Cohesion: 0.19
Nodes (4): format_ncp_cmd_for_log(), NcpFrame, _error_response(), _make_response()

### Community 117 - "ber.py"
Cohesion: 0.16
Nodes (11): _pdu(), build(), _varbind(), encode(), _length(), _oid(), oid_text(), sequence() (+3 more)

### Community 118 - "EphemeralHost"
Cohesion: 0.15
Nodes (3): EphemeralHost, Job, _when()

### Community 119 - "subprocess"
Cohesion: 0.18
Nodes (6): dev_address(), main(), default_interface(), _run(), _nft(), _json_command()

### Community 120 - "db.yaml"
Cohesion: 0.12
Nodes (16): build, command, timeout, check_health, command, timeout, emergency, action (+8 more)

### Community 124 - "_NodeSpContext"
Cohesion: 0.09
Nodes (3): _NodeSpContext, Peer, Ctx

### Community 125 - "test_operate.py"
Cohesion: 0.08
Nodes (17): OperateRequest, NcpRemoteError, _admit(), _echo(), _elect(), _FakeFleet, _node(), _RemoteConsole (+9 more)

### Community 127 - "package.py"
Cohesion: 0.22
Nodes (8): _add_text(), main(), _name(), _pip(), _platforms(), _project(), _requirements(), _standalone_python()

### Community 128 - "NcpConfig"
Cohesion: 0.12
Nodes (6): NcpConfig, NcpView, NndpConfig, NndpView, SpConfig, SpView

### Community 129 - "mount"
Cohesion: 0.28
Nodes (15): esc(), hexBytes(), mount(), api(), append(), loadFieldNames(), loop(), restart() (+7 more)

### Community 130 - "now_ms"
Cohesion: 0.05
Nodes (18): execute_nit_locate(), LocateInput, Authority, CreationToken, Nit, NitEntry, now_ms(), test_only_one_founder_token_per_usd() (+10 more)

### Community 132 - "MutationProperties"
Cohesion: 0.08
Nodes (4): from_text(), pack(), useful_transmutation_time(), _link_rate()

### Community 133 - "State"
Cohesion: 0.10
Nodes (12): execute_nal_revoke(), execute_node_rekey(), execute_properties_export(), execute_properties_import(), FileInput, _node(), RevokeInput, export_signed() (+4 more)

### Community 134 - "_format_uptime"
Cohesion: 0.22
Nodes (3): TestFormatUptime, TestFormatUptime, _format_uptime()

### Community 135 - "agent.py"
Cohesion: 0.12
Nodes (5): _SnmpPending, parse_engine_id(), parse_managers(), parse_receivers(), test_trap_receivers_are_checked()

### Community 136 - "fake.yaml"
Cohesion: 0.14
Nodes (13): build, command, check_health, command, dependencies, emergency, action, name (+5 more)

### Community 137 - "_bar"
Cohesion: 0.23
Nodes (3): TestBar, TestBar, _bar()

### Community 138 - "demo-vip/client.py"
Cohesion: 0.53
Nodes (3): connect(), main(), stamp()

### Community 140 - "ServiceAreaView"
Cohesion: 0.16
Nodes (3): ServiceAreaView, UscView, UsdView

### Community 141 - "_compute_reference_names"
Cohesion: 0.19
Nodes (4): TestComputeReferenceNames, _collect_sticky(), _compute_reference_names(), _run_preemption()

### Community 142 - "UsdConfig"
Cohesion: 0.17
Nodes (7): ServiceAreaConfig, UscConfig, UsdConfig, _commit(), test_a_management_address_is_a_usable_host_address(), test_authority_refuses_a_shared_or_misplaced_address(), test_authority_signs_both_addresses_in_the_usd_properties()

### Community 145 - "MutationView"
Cohesion: 0.16
Nodes (3): MutationView, PreparationView, ServiceView

### Community 148 - "ipaddress"
Cohesion: 0.16
Nodes (8): _ipv4_or_empty(), check_cidr(), from_parameters(), Management, to_parameters(), system_routes(), test_prefix_conflict_with_node_addresses(), test_parameters_round_trip_and_ranges()

### Community 149 - "LogBuffer"
Cohesion: 0.07
Nodes (6): _facility_of_logger(), LogBuffer, _mnemonic(), SyslogMessage, test_logbuffer_formats_like_ios(), test_logbuffer_keeps_only_buffered_level()

### Community 150 - "system.py"
Cohesion: 0.12
Nodes (4): _generated_ulid(), Role, _ulid_or_empty(), ServiceType

### Community 151 - "VlanLinks"
Cohesion: 0.16
Nodes (3): keep_secondaries(), System, VlanLinks

### Community 152 - "distance.py"
Cohesion: 0.22
Nodes (4): choose(), distance(), Measure, sample()

### Community 154 - "NcpCommandId"
Cohesion: 0.06
Nodes (12): _make_response_bytes(), TestNcpClient, _make_ok_response(), _make_packet(), TestRevokeOnShutdown, fake_send(), fake_send(), fake_send() (+4 more)

### Community 156 - "_make_daemon"
Cohesion: 0.08
Nodes (13): _err(), _make_daemon(), _make_endorsement_payload(), _ok(), TestBootstrap, TestJoin, TestStoreEndorsement, TestSyncNqtFrom (+5 more)

### Community 158 - "ed25519/__init__.py"
Cohesion: 0.07
Nodes (3): b64u(), Ed25519Certificate, unb64u()

### Community 159 - "overview.py"
Cohesion: 0.17
Nodes (10): empty_reason(), show_interfaces(), show_ip_route(), show_processes(), show_protocols(), show_tables(), show_tech_support(), show_users() (+2 more)

### Community 160 - "NCPPacket"
Cohesion: 0.16
Nodes (3): NCPCommand, NCPData, NCPPacket

### Community 161 - "RequestEmergencyRequest"
Cohesion: 0.21
Nodes (3): TestRequestEmergency, RequestEmergencyRequest, RequestEmergencyResponse

### Community 163 - "codec.py"
Cohesion: 0.06
Nodes (12): encode_mutations(), NodeRecord, Role, role_allows(), LocalSettings, Entry, Exclusion, Exclusions (+4 more)

### Community 164 - "_OperatorCompleter"
Cohesion: 0.17
Nodes (5): _choices(), completions(), root_completions(), _operator(), _OperatorCompleter

### Community 166 - "test_coverage_web.py"
Cohesion: 0.21
Nodes (4): TestGetStateReason, TestInvalidateSnapshotCache, _get_state_reason(), invalidate_snapshot_cache()

### Community 167 - "test_yaml_config.py"
Cohesion: 0.17
Nodes (4): test_dev_addresses(), test_readable_names_become_labels(), test_spec_roles_are_kept(), test_unknown_role_is_refused()

### Community 168 - "MountService"
Cohesion: 0.17
Nodes (3): create_protocol(), run_server(), NCPProtocol

### Community 169 - "run_line"
Cohesion: 0.15
Nodes (4): reset_web_confirmation(), web_confirmation(), WebConfirmation, run_line()

### Community 170 - "._answer"
Cohesion: 0.19
Nodes (3): install(), offered(), OperateServer

### Community 172 - "bundle-install.sh"
Cohesion: 0.52
Nodes (6): die(), info(), python_ok(), bundle-install.sh script, success(), warn()

### Community 173 - "install.sh"
Cohesion: 0.52
Nodes (6): die(), info(), python_ok(), install.sh script, success(), warn()

### Community 177 - "db.sh"
Cohesion: 0.67
Nodes (5): check(), db.sh script, start(), stop(), stop_replicator()

### Community 178 - "neighbor_rows"
Cohesion: 0.14
Nodes (7): clear_nndp_neighbors(), execute_nndp_restart(), nearest_rows(), neighbor_rows(), show_nndp(), show_nndp_neighbors(), show_nndp_services()

### Community 179 - "uninstall.sh"
Cohesion: 0.60
Nodes (5): die(), info(), uninstall.sh script, success(), warn()

### Community 180 - "BootstrapConfig"
Cohesion: 0.18
Nodes (4): BootstrapConfig, BootstrapView, TrustAnchorConfig, TrustAnchorView

### Community 182 - "tun.py"
Cohesion: 0.08
Nodes (7): LinuxTun, Memberships, MemoryTun, open_tun(), _run(), _set_interface_knob(), WintunTun

### Community 189 - "test_topology.py"
Cohesion: 0.38
Nodes (7): _machine(), _node(), _show(), test_a_node_shows_its_usc_its_usd_and_itself(), test_an_elected_usd_operator_lists_its_roles(), test_show_node_and_show_topology_carry_the_machine_id(), test_the_machine_id_is_read_from_the_host()

### Community 194 - "NalView"
Cohesion: 0.20
Nodes (4): NalEntryConfig, NalView, UscPeerConfig, UscPeerView

### Community 197 - "node/crypto.py"
Cohesion: 0.08
Nodes (5): CatalogService, _Pending, SpContext, SpEngine, Payload

### Community 213 - "test_transmutation_dynamic.py"
Cohesion: 0.28
Nodes (3): TestDynamicTransmutation, dynamic_service_effective_reference_load(), dynamic_transmutation_delay_scale()

### Community 220 - "Plan"
Cohesion: 0.11
Nodes (8): Plan, ruleset(), Served, test_connections_are_spread_by_hash_with_the_vip_substituted(), test_every_host_reaches_its_instance_from_the_vip(), test_no_instance_takes_clients_no_rule(), test_only_the_allowed_sources_reach_the_management_vip(), test_the_owners_own_instance_sees_the_same_substituted_address()

### Community 221 - "parameter"
Cohesion: 0.09
Nodes (3): reselect(), Neighbor, parameter()

### Community 242 - "sys"
Cohesion: 0.20
Nodes (4): _exchange(), get_status(), _get_status_tcp(), _get_status_unix()

## Knowledge Gaps
- **1 isolated node(s):** `USMD-RDSH`
  These have ≤1 connection - possible missing edges. (Counts symbols only; 2437 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **91 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Node` connect `Node` to `runtime.py`, `now_ms`, `test_authority_services.py`, `MutationProperties`, `.key`, `State`, `Raft`, `.start`, `handshake.py`, `Reader`, `test_ncp02_transport.py`, `.node_id`, `node/nndp.py`, `NcpHandlers`, `ipaddress`, `VlanLinks`, `Writer`, `codec.py`, `SigningKey`, `NcpTransport`, `Value`, `.management_plans`, `UsdProperties`, `usmd_rdsh/node/node.py`, `test_ephemeral.py`, `node/services.py`, `ServiceSpec`, `test_topology.py`, `test_balance.py`, `startup.py`, `MutationProperties`, `node/crypto.py`, `FakeSystem`, `.call`, `.service_environment`, `management.py`, `exposure.py`, `NcpTimeout`, `Plan`, `parameter`, `LoadMonitor`, `_NodeSpContext`, `test_operate.py`?**
  _High betweenness centrality (0.072) - this node is a cross-community bridge._
- **Are the 62 inferred relationships involving `Node` (e.g. with `Authority` and `BalanceHost`) actually correct?**
  _`Node` has 62 INFERRED edges - model-reasoned connections that need verification._
- **What connects `USMD-RDSH` to the rest of the system?**
  _1 weakly-connected nodes found - possible missing edges._
- **Should `Error` be split into smaller, more focused modules?**
  _Cohesion score 0.043202257097513665 - nodes in this community are weakly interconnected._
- **Why does `NodeRole` connect `NodeRole` to `TestNodeRole`, `TestNodeEndorsementList`, `.generate`, `time`, `test_coverage_utils.py`, `should_grant_vote`, `Result`, `Ed25519Pair`, `NodeDaemon`, `NcpCommandId`, `QuorumManager`, `_make_daemon`?**
  _High betweenness centrality (0.030) - this node is a cross-community bridge._
- **Are the 55 inferred relationships involving `Result` (e.g. with `TestResultAll` and `TestResultErr`) actually correct?**
  _`Result` has 55 INFERRED edges - model-reasoned connections that need verification._
- **Should `runtime.py` be split into smaller, more focused modules?**
  _Cohesion score 0.061057692307692306 - nodes in this community are weakly interconnected._