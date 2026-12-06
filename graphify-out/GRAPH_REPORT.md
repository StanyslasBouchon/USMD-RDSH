# Graph Report - zen-cannon-94ad33  (2026-12-06)

## Corpus Check
- 293 files · ~315,983 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 13 file(s) not represented in the graph (top: (none) 9, .env 2, .lock 1)

## Summary
- 6539 nodes · 17089 edges · 247 communities (133 shown, 114 thin omitted)
- Extraction: 87% EXTRACTED · 13% INFERRED · 0% AMBIGUOUS · INFERRED: 2261 edges (avg confidence: 0.9)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `b5face6d`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- Result
- Result
- mutation/__init__.py
- os
- usmd_rdsh/node/node.py
- bridge.py
- overview.py
- BaseModel
- NodeRole
- WireError
- Value
- .node_id
- SpEngine
- ed25519/__init__.py
- Reader
- node/raft.py
- Node
- NndpService
- test_coverage_ncp_commands.py
- operate.py
- now_ms
- actions/catalog.py
- _make_daemon
- .generate
- .event
- test_coverage_utils.py
- Raft
- SnmpAgent
- IPv4
- SigningKey
- runtime.py
- node/ephemeral.py
- control.py
- Node
- Plan
- agent.py
- NodeQuorumTable
- test_cli.py
- NcpFrame
- State
- ipaddress
- snmp
- test_authority_services.py
- NcpTransport
- test_snmp.py
- TestNodeIdentityTable
- NodeDaemon
- test_control.py
- CtlServer
- test_coverage_ctl.py
- usmd_rdsh/web/server.py
- LogBuffer
- TestNcpCommandHandler
- ServiceAreaConfig
- _make_nrt_daemon
- _Cursor
- tun.py
- ResourceUsage
- .management_plans
- UsmdShell
- asyncio
- dissect.py
- usm.py
- views.py
- test_operators.py
- Writer
- RequestVoteResponse
- .parse
- test_sp01_engine.py
- web/ephemeral.py
- actions/domain.py
- TestNodeEndorsementList
- WebRouter
- FilterError
- pg.yaml
- Service
- node_ops.py
- actions/ephemeral.py
- NodeConfig
- test_management.py
- NodeReferenceTable
- parameter
- PacketCapture
- data_ids.py
- exposure.py
- test_ephemeral.py
- WebServer
- ephemeral.js
- test_ncp02_transport.py
- config_forms.py
- yaml_config.py
- _make_qm
- NodeReferenceList
- _factory
- test_balance.py
- CpuSampler
- _load_or_generate_keys
- should_grant_vote
- MutationCatalog
- usmd/__main__.py
- threading
- pg.sh
- echo.yaml
- ShellFactory
- EventBus
- HereIAmPacket
- print_status
- collect_all_nodes
- UnifiedSystemCluster
- EphemeralHost
- .call
- main.py
- LoadMonitor
- NrlEntry
- Cluster
- NcpServer
- _NndpListenerProtocol
- db.yaml
- lifecycle.py
- UscProperties
- .rekey
- shows.py
- SpContext
- TestGetInterfaceBroadcasts
- package.py
- mount
- dissect_ncp_fragment
- TestEdbParser
- node/capture.py
- Nit
- _format_uptime
- Ctx
- fake.yaml
- _bar
- RevokeEndorsementRequest
- test_coverage_web.py
- packets.py
- TestScheduleRejoin
- NCPProtocol
- TestBuildParser
- _router
- _normalize_nrt_rows
- TestNodeDaemonSnapshot
- _compute_reference_names
- _NodeSpContext
- MutationProperties
- ._decode_packet
- TestHiaData
- TestNodeRole
- test_yaml_config.py
- run_line
- NqtEntry
- TestNodeState
- MutationView
- sys
- _build_inactive_stub
- _log_ref_change
- ._make_peer_daemon
- ServiceAreaView
- VlanLinks
- NCPPacket
- sys/tables.py
- RequestVoteRequest
- test_transmutation_dynamic.py
- ServiceConfig
- MutationConfig
- _format_reference_load_for_log
- bundle-install.sh
- install.sh
- version.py
- _ResultCollector
- _ResultCollector
- db.sh
- demo-vip/client.py
- uninstall.sh
- TestResultErr
- TestResultOk
- TestNodeDaemonBootstrap
- resolve_node_snapshot
- ServiceCommand
- Yaml12Loader
- TestResultHideReveal
- BitVec
- KeyPair
- test_coverage_node.py
- TestService
- ServiceRunner
- sys/raft.py
- QuorumElectionConfig
- WebDashboardConfig
- QuorumOptions
- .attach
- ReplayWindow
- SyslogMessage
- TestServiceType
- test_web_service_file_upload
- test_local_console_keys
- _StateHolder
- USMD-RDSH
- nndp_ports
- nndp_ports
- test_nodes_heard_active_are_measured_before_their_records_say_so

## God Nodes (most connected - your core abstractions)
1. `Node` - 226 edges
2. `Result` - 142 edges
3. `Reader` - 114 edges
4. `WireError` - 101 edges
5. `Writer` - 90 edges
6. `Node` - 89 edges
7. `ErrorKind` - 84 edges
8. `NodeState` - 82 edges
9. `NodeDaemon` - 80 edges
10. `NodeConfig` - 74 edges

## Surprising Connections (you probably didn't know these)
- `test_dev_addresses()` --calls--> `dev_address()`  [INFERRED]
  tests/test_yaml_config.py → src/usmd_rdsh/cli/startup.py
- `test_cli_prefix_length_matches_the_wire()` --uses--> `ServiceAreaConfig`  [INFERRED]
  tests/test_authority_services.py → src/usmd_rdsh/cli/views/domain.py
- `scenario()` --calls--> `balance_rows()`  [INFERRED]
  tests/test_balance.py → src/usmd_rdsh/cli/actions/catalog.py
- `test_configured_packages_join_the_signed_service_file()` --calls--> `_service_file()`  [INFERRED]
  tests/test_ephemeral.py → src/usmd_rdsh/cli/bridge.py
- `_commit()` --uses--> `MutationConfig`  [INFERRED]
  tests/test_authority_services.py → src/usmd_rdsh/cli/views/services.py

## Import Cycles
- 5-file cycle: `src/usmd_rdsh/cli/runtime.py -> src/usmd_rdsh/cli/store.py -> src/usmd_rdsh/cli/yaml_config.py -> src/usmd_rdsh/cli/views/__init__.py -> src/usmd_rdsh/cli/views/system.py -> src/usmd_rdsh/cli/runtime.py`

## Communities (247 total, 114 thin omitted)

### Community 0 - "Result"
Cohesion: 0.04
Nodes (18): BitOrder, Msb, BitDecoder, Frame, FrameDecoder, EventDecoder, EventEncoder, MountService (+10 more)

### Community 1 - "Result"
Cohesion: 0.03
Nodes (33): handler_ctx(), TestNndpService, TestGetResourceUsage, handler_ctx(), _make_err_response(), _get_resource_usage(), _CoreComponents, _init_core() (+25 more)

### Community 2 - "mutation/__init__.py"
Cohesion: 0.10
Nodes (8): TestMutationAssignment, apply_hosting_to_local_node(), compute_hosting_planes(), dynamic_service_names(), dynamics_claimed_by_reference_peers(), peer_claimed_dynamic_names(), static_service_names(), ServiceType

### Community 3 - "os"
Cohesion: 0.03
Nodes (21): Subscription, _directory_size(), get_node_properties(), NodeProperties, HereIAmData, MountService, HereIAmReceivedEvent, MountService (+13 more)

### Community 4 - "usmd_rdsh/node/node.py"
Cohesion: 0.03
Nodes (41): _label(), unb64u(), Identity, load_identity(), _prototype(), save_identity(), useful_transmutation_time(), Area (+33 more)

### Community 5 - "bridge.py"
Cohesion: 0.06
Nodes (22): _attached_files(), AuthorityBridge, _changed(), _check_management(), _check_mutation(), _check_node_addresses(), _check_service_ids(), _content() (+14 more)

### Community 6 - "overview.py"
Cohesion: 0.04
Nodes (36): CaptureRow, clear_capture(), FieldRow, _hexdump(), _render(), show_capture(), show_capture_fields(), show_capture_statistics() (+28 more)

### Community 7 - "BaseModel"
Cohesion: 0.08
Nodes (11): CaptureConfig, CaptureView, GlobalConfig, GlobalView, LoggingConfig, LoggingView, ServiceHostConfig, ServiceHostView (+3 more)

### Community 8 - "NodeRole"
Cohesion: 0.03
Nodes (15): _make_endorsement_payload(), TestEndorsementFactory, TestEndorsementVerifier, TestNodeAccessList, TestAnnouncePromotionFn, TestOnPromotionAnnouncedFn, TestPromoteSelf, NodeAccessList (+7 more)

### Community 9 - "WireError"
Cohesion: 0.04
Nodes (40): unpack(), AgreementKey, CryptoError, hkdf(), is_valid(), open_sealed(), seal(), verify() (+32 more)

### Community 10 - "Value"
Cohesion: 0.06
Nodes (32): Value, _c32(), _c64(), cpu_model(), date_and_time(), Host, ticks(), _if_indexes() (+24 more)

### Community 12 - "SpEngine"
Cohesion: 0.12
Nodes (3): _Pending, SpEngine, Payload

### Community 13 - "ed25519/__init__.py"
Cohesion: 0.06
Nodes (4): b64u(), Ed25519Certificate, Ed25519KeyPair, unb64u()

### Community 14 - "Reader"
Cohesion: 0.07
Nodes (18): import_signed(), _error(), _loop_time(), NcpHandlers, _ok(), _permille(), ack_body(), decode_mutations() (+10 more)

### Community 15 - "node/raft.py"
Cohesion: 0.07
Nodes (21): LogRecord, RecordType, assign_record(), Assignment, balance_record(), operator_record(), _PendingSnapshot, release_record() (+13 more)

### Community 17 - "NndpService"
Cohesion: 0.07
Nodes (10): service_of(), NearestServices, NndpService, _Protocol, ServiceEntry, VectorEntry, test_one_sender_cannot_fill_the_table(), test_local_instance_and_withdrawal() (+2 more)

### Community 18 - "test_coverage_ncp_commands.py"
Cohesion: 0.03
Nodes (17): TestAnnouncePromotionRequest, TestAnnouncePromotionResponse, TestGetNqtRequest, TestGetStatus, TestRequestHelp, TestRequestSnapshotRequest, TestRequestSnapshotResponse, AnnouncePromotionRequest (+9 more)

### Community 19 - "operate.py"
Cohesion: 0.06
Nodes (24): resolve_targets(), _choices(), completions(), _dump(), enter(), Fleet, is_complete(), _matches() (+16 more)

### Community 20 - "now_ms"
Cohesion: 0.04
Nodes (53): clear_exclusions(), ClearExclusion, execute_nit_locate(), LocateInput, NalRow, NelRow, nit_rows(), NitRow (+45 more)

### Community 21 - "actions/catalog.py"
Cohesion: 0.09
Nodes (23): _balance_here(), balance_rows(), _balance_text(), BalanceRow, catalog_rows(), CatalogRow, exposure_rows(), _exposure_text() (+15 more)

### Community 22 - "_make_daemon"
Cohesion: 0.07
Nodes (16): TestGetNqtResponse, _err(), _make_daemon(), _ok(), TestBootstrap, TestJoin, TestStoreEndorsement, TestSyncNqtFrom (+8 more)

### Community 23 - ".generate"
Cohesion: 0.04
Nodes (19): TestEd25519Pair, _make_hia_packet(), TestOnPeerDiscovered, ed_keypair(), handler(), usd_config(), TestHereIAmPacket, keypair() (+11 more)

### Community 24 - ".event"
Cohesion: 0.08
Nodes (4): from_text(), pack(), dependency_order(), ServiceSpec

### Community 25 - "test_coverage_utils.py"
Cohesion: 0.06
Nodes (9): TestCloseStreamWriter, TestResultAll, TestWebState, close_stream_writer(), WebServer, configure(), get_state(), set_state() (+1 more)

### Community 26 - "Raft"
Cohesion: 0.12
Nodes (3): answer(), Raft, test_raft_snapshot_pages_wait_for_all()

### Community 27 - "SnmpAgent"
Cohesion: 0.07
Nodes (12): SnmpConfig, _Protocol, SnmpAgent, oid_text(), service_name_oid(), service_owner_oid(), engine_id_for(), _free_port() (+4 more)

### Community 28 - "IPv4"
Cohesion: 0.11
Nodes (5): Flow, FlowTable, reverse(), fragment(), IPv4

### Community 29 - "SigningKey"
Cohesion: 0.07
Nodes (29): Advert, advert(), gratuitous_arp(), SigningKey, ask(), HereIAm, NndpHooks, _capture_of() (+21 more)

### Community 30 - "runtime.py"
Cohesion: 0.03
Nodes (30): clear_logging(), LogRow, show_logging(), ShowLoggingInput, apply_local(), _apply_nal(), _apply_usc_peers(), _check_anchors() (+22 more)

### Community 31 - "node/ephemeral.py"
Cohesion: 0.07
Nodes (24): Balance, check_file_name(), visit(), Exposure, Management, _parse_balance(), _parse_expose(), _parse_files() (+16 more)

### Community 32 - "control.py"
Cohesion: 0.09
Nodes (13): _answers(), attach(), available(), ControlClient, ControlServer, _lines(), _print(), _print_marked() (+5 more)

### Community 33 - "Node"
Cohesion: 0.03
Nodes (20): _make_daemon(), TestHeartbeatLoop, _run(), _run(), _run(), _run(), _run(), _run() (+12 more)

### Community 34 - "Plan"
Cohesion: 0.05
Nodes (23): BalanceHost, buckets(), dr_ruleset(), _Held, _knob(), Plan, ruleset(), Served (+15 more)

### Community 35 - "agent.py"
Cohesion: 0.08
Nodes (22): AgentStats, _parse_pdu(), _pdu(), _Request, build(), _varbind(), BerError, children() (+14 more)

### Community 37 - "test_cli.py"
Cohesion: 0.14
Nodes (13): _run(), test_authority_commit_signs_and_others_refuse(), test_configuration_is_committed_saved_and_shown(), test_data_id_commands(), test_incoherent_usd_is_refused_inside_the_node(), test_observed_state_cannot_be_declared(), test_question_mark_lists_what_may_follow(), test_service_catalogue_checks_areas() (+5 more)

### Community 38 - "NcpFrame"
Cohesion: 0.03
Nodes (34): _make_response_bytes(), TestNcpClient, TestNcpCommandId, TestNcpFrame, TestNcpVersion, _make_frame(), _make_ok_response(), _make_packet() (+26 more)

### Community 39 - "State"
Cohesion: 0.08
Nodes (15): empty_reason(), with_reason(), output(), execute_nal_revoke(), execute_node_rekey(), execute_properties_export(), execute_properties_import(), FileInput (+7 more)

### Community 40 - "ipaddress"
Cohesion: 0.07
Nodes (14): _ipv4_or_empty(), _SnmpPending, SnmpView, check_cidr(), from_parameters(), Management, to_parameters(), system_routes() (+6 more)

### Community 41 - "snmp"
Cohesion: 0.04
Nodes (44): bootstrap, ctl_socket, keys_file, nndp_ttl, node, address, role, ports (+36 more)

### Community 42 - "test_authority_services.py"
Cohesion: 0.11
Nodes (16): _authority_node(), _commit(), test_a_node_without_the_key_accepts_service_files_it_cannot_see(), test_an_exposed_service_gets_its_port_peers_and_probe(), test_area_containing_a_node_address_refused(), test_cli_prefix_length_matches_the_wire(), test_dependency_outside_catalogue_or_area_refused(), test_export_import_round_trip() (+8 more)

### Community 43 - "NcpTransport"
Cohesion: 0.09
Nodes (6): fragment_ack_body(), NcpTransport, ticker(), _Outgoing, RateLimiter, test_rate_limiter_window_and_bound()

### Community 44 - "test_snmp.py"
Cohesion: 0.08
Nodes (26): _agent(), _factory(), _fake(), _NoNode, _request(), _response(), _run(), _State (+18 more)

### Community 47 - "test_control.py"
Cohesion: 0.12
Nodes (8): _Node, _script(), test_a_confirmation_is_shown_once_without_the_refusal(), test_a_confirmation_not_given_stops_the_script(), test_a_failed_commit_stops_the_script_and_aborts_the_block(), test_a_script_runs_every_line_and_exits_0(), test_an_unknown_line_stops_the_script(), test_usmd_attaches_to_the_running_node()

### Community 48 - "CtlServer"
Cohesion: 0.11
Nodes (5): TestCtlServer, _make_snapshot(), TestCtlServer, TestCtlServerTCP, CtlServer

### Community 49 - "test_coverage_ctl.py"
Cohesion: 0.12
Nodes (10): TestFormatExpiry, TestPrintNqt, TestPrintNrl, TestPrintNrt, TestRow, _format_expiry(), _print_nqt(), _print_nrl() (+2 more)

### Community 50 - "usmd_rdsh/web/server.py"
Cohesion: 0.06
Nodes (3): reset_web_confirmation(), web_confirmation(), WebConfirmation

### Community 51 - "LogBuffer"
Cohesion: 0.11
Nodes (3): _facility_of_logger(), LogBuffer, _mnemonic()

### Community 52 - "TestNcpCommandHandler"
Cohesion: 0.05
Nodes (12): TestInformReferenceNodeRequest, TestRequestApproval, TestRequestEmergency, _make_frame(), TestNcpCommandHandler, InformReferenceNodeRequest, RequestApprovalRequest, RequestEmergencyRequest (+4 more)

### Community 53 - "ServiceAreaConfig"
Cohesion: 0.16
Nodes (6): ServiceAreaConfig, UscConfig, UsdConfig, _commit(), test_authority_refuses_a_shared_or_misplaced_address(), test_authority_signs_both_addresses_in_the_usd_properties()

### Community 54 - "_make_nrt_daemon"
Cohesion: 0.08
Nodes (10): TestCheckDistanceRequest, TestCheckDistanceResponse, _err(), _make_nrt_daemon(), _ok(), TestUpdateNrtForPeer, TestUpdateReferenceNodes, _update_nrt_for_peer() (+2 more)

### Community 55 - "_Cursor"
Cohesion: 0.14
Nodes (13): Item, _Cursor, _object(), _req_balance(), _req_balance_standby(), _req_balance_status(), _req_balance_takeover(), _req_management_id() (+5 more)

### Community 56 - "tun.py"
Cohesion: 0.07
Nodes (8): _run(), LinuxTun, Memberships, MemoryTun, open_tun(), _run(), _set_interface_knob(), WintunTun

### Community 57 - "ResourceUsage"
Cohesion: 0.09
Nodes (5): TestDistanceCalculator, TestResourceUsage, DistanceCalculator, DistanceResult, ResourceUsage

### Community 59 - "UsmdShell"
Cohesion: 0.07
Nodes (6): remote_line(), _key_bindings(), _operator(), _OperatorCompleter, _Refusing, UsmdShell

### Community 60 - "asyncio"
Cohesion: 0.13
Nodes (12): _spec(), test_no_sp_address_refuses_build_update_and_health(), test_only_instance_addresses_make_identifiers(), test_other_uuids_are_not_data_identifiers(), test_postgresql_text_sets_the_prefix_and_refuses_odd_database_names(), test_sequences_get_the_usmd_variables(), test_sequences_of_one_service_never_overlap(), _node() (+4 more)

### Community 61 - "dissect.py"
Cohesion: 0.16
Nodes (21): dissect_ncp(), dissect_nndp(), _enum_name(), _hex16(), _ids(), _ncp_body(), _ncp_response(), _req_check_distance() (+13 more)

### Community 62 - "usm.py"
Cohesion: 0.06
Nodes (18): check_usm_user(), UsmUserConfig, auth_offset_of(), start(), AuthProtocol, build(), check_digest(), _des() (+10 more)

### Community 63 - "views.py"
Cohesion: 0.11
Nodes (13): dashboard(), download_catalog_mutation_yaml(), download_node_mutation_yaml(), index(), _is_authenticated(), login_required(), login_required_sync(), wrapper() (+5 more)

### Community 64 - "test_operators.py"
Cohesion: 0.11
Nodes (12): _founder(), test_master_elects_then_deposes_the_operators(), scenario(), test_missing_usc_operator_is_reported(), scenario(), _handshake(), _pair(), test_both_sides_derive_mirrored_keys() (+4 more)

### Community 65 - "Writer"
Cohesion: 0.06
Nodes (11): CreationToken, EndorsementPacket, NodeRecord, OperateRequest, _roles(), Entry, NodeTable, Writer (+3 more)

### Community 66 - "RequestVoteResponse"
Cohesion: 0.12
Nodes (6): TestRequestVoteResponse, _err(), _ok(), TestQuorumManagerRun, TestRequestVoteFn, RequestVoteResponse

### Community 67 - ".parse"
Cohesion: 0.12
Nodes (3): TestServiceYamlParser, parse_mutation_web_input(), ServiceYamlParser

### Community 68 - "test_sp01_engine.py"
Cohesion: 0.22
Nodes (13): Clock, _pair(), pump(), test_abandoned_handshake_makes_peer_ineligible(), test_area_isolation_and_unknown_destination_are_dropped(), test_broadcast_reaches_mutation_members_once(), test_df_packet_above_mtu_gets_frag_needed(), test_duplicate_broadcast_is_written_once() (+5 more)

### Community 69 - "web/ephemeral.py"
Cohesion: 0.13
Nodes (17): deploy(), waiting_rows(), attach_contents(), act(), _check(), _contents(), handle(), _is_signed() (+9 more)

### Community 70 - "actions/domain.py"
Cohesion: 0.04
Nodes (44): clear_sp_flows(), DeclaredState, execute_node_state(), ParameterRow, parse_state(), show_ncp(), show_ncp_commands(), show_ncp_errors() (+36 more)

### Community 71 - "TestNodeEndorsementList"
Cohesion: 0.08
Nodes (3): _make_packet(), TestEndorsementPacket, TestNodeEndorsementList

### Community 72 - "WebRouter"
Cohesion: 0.07
Nodes (9): _render(), show_configuration(), show_running_config(), show_startup_config(), write_erase(), write_memory(), PageResponse, _TokenAuthenticator (+1 more)

### Community 73 - "FilterError"
Cohesion: 0.26
Nodes (4): compile_filter(), FilterError, _Parser, _tokens()

### Community 74 - "pg.yaml"
Cohesion: 0.06
Nodes (30): balance, mode, port, vip, vlan, build, command, timeout (+22 more)

### Community 75 - "Service"
Cohesion: 0.13
Nodes (6): TestServiceLifecycleRunner, runner(), TestServiceUpdateFlow, runner(), ServiceLifecycleRunner, Service

### Community 76 - "node_ops.py"
Cohesion: 0.16
Nodes (22): EmergencyInput, EmergencyReason, execute_authority_keygen(), execute_authority_token_create(), execute_distance_measure(), execute_management_id_request(), execute_node_admission(), execute_node_emergency() (+14 more)

### Community 77 - "actions/ephemeral.py"
Cohesion: 0.11
Nodes (17): DeployInput, execute_ephemeral_deploy(), execute_ephemeral_run(), execute_ephemeral_sign(), load(), _node(), _on_node(), _read() (+9 more)

### Community 78 - "NodeConfig"
Cohesion: 0.12
Nodes (3): TestNodeConfig, TestNodeDaemonInit, NodeConfig

### Community 79 - "test_management.py"
Cohesion: 0.12
Nodes (12): ManagementHost, Plan, _user(), _authority_node(), _node(), test_a_failure_is_reported_then_retried_and_a_crash_is_cleaned_up(), test_a_management_address_is_a_usable_host_address(), test_a_shared_sub_interface_survives_a_crash_until_its_last_user() (+4 more)

### Community 81 - "parameter"
Cohesion: 0.07
Nodes (6): choose(), distance(), Measure, reselect(), sample(), parameter()

### Community 82 - "PacketCapture"
Cohesion: 0.12
Nodes (4): Packet, PacketCapture, _split(), test_ring_is_bounded_and_wakes_waiters()

### Community 83 - "data_ids.py"
Cohesion: 0.09
Nodes (17): _address(), DataIdInput, execute_data_id_generate(), GenerateInput, PostgresInput, ServiceInput, show_data_id(), show_data_id_postgresql() (+9 more)

### Community 84 - "exposure.py"
Cohesion: 0.09
Nodes (9): ExposureTable, _nft(), public_port(), Rule, ruleset(), backends(), test_rules_are_applied_once_and_a_refusal_is_kept(), test_the_port_is_60000_plus_the_service_id() (+1 more)

### Community 85 - "test_ephemeral.py"
Cohesion: 0.12
Nodes (26): host_of(), sign_job(), _authority(), _commit(), _counting_job(), _job(), _node(), _py() (+18 more)

### Community 86 - "WebServer"
Cohesion: 0.09
Nodes (4): fetch(), self_signed_certificate(), _Transport, WebServer

### Community 87 - "ephemeral.js"
Cohesion: 0.19
Nodes (26): eph, EPH_STATUS, ephActivate(), ephBuild(), ephCheck(), ephDeploy(), ephDrawButtons(), ephDrawCheck() (+18 more)

### Community 88 - "test_ncp02_transport.py"
Cohesion: 0.07
Nodes (26): NcpTimeout, _close(), _pair(), Peer, test_duplicate_request_answered_from_cache(), scenario(), test_multi_fragment_request_is_acknowledged(), scenario() (+18 more)

### Community 89 - "config_forms.py"
Cohesion: 0.16
Nodes (10): after_commit(), apply(), _field(), _kind(), lines_for(), _plain(), _quote(), schema() (+2 more)

### Community 90 - "yaml_config.py"
Cohesion: 0.11
Nodes (10): migrate(), dump(), _non_empty(), parse(), _plain(), _role(), _set(), _tree() (+2 more)

### Community 91 - "_make_qm"
Cohesion: 0.14
Nodes (6): _make_qm(), TestOnPromotionAnnounced, TestQuorumManagerAccessors, TestQuorumManagerConstruction, TestQuorumManagerLiveness, TestShouldGrantVote

### Community 94 - "test_balance.py"
Cohesion: 0.06
Nodes (31): AdvertKeeper, _advert(), _Clock, _master(), _peer(), _standby(), _taken_over(), test_a_direct_return_owner_and_its_hosts() (+23 more)

### Community 96 - "_load_or_generate_keys"
Cohesion: 0.07
Nodes (8): TestAeadCipher, TestHkdfDeriver, TestX25519Pair, TestLoadOrGenerateKeys, _load_or_generate_keys(), AeadCipher, HkdfDeriver, X25519Pair

### Community 98 - "MutationCatalog"
Cohesion: 0.13
Nodes (4): TestMutationCatalog, _CatalogEntry, MutationCatalog, MutationSummary

### Community 99 - "usmd/__main__.py"
Cohesion: 0.13
Nodes (6): _build_parser(), main(), _run_daemon(), _run_daemon_unix(), _run_daemon_windows(), _run_status()

### Community 100 - "threading"
Cohesion: 0.18
Nodes (7): listen(), log(), main(), push(), send(), main(), serve()

### Community 101 - "pg.sh"
Cohesion: 0.27
Nodes (19): check(), clone(), find_primary(), follow(), init_primary(), is_primary(), log(), lower_address() (+11 more)

### Community 102 - "echo.yaml"
Cohesion: 0.10
Nodes (20): balance, mode, port, vip, vlan, build, command, check_health (+12 more)

### Community 103 - "ShellFactory"
Cohesion: 0.11
Nodes (8): UsmdConfirmPrompt, console_actor(), banner(), ShellFactory, _run_commands(), request(), _serve(), ready()

### Community 105 - "HereIAmPacket"
Cohesion: 0.08
Nodes (3): MountService, run_client(), HereIAmPacket

### Community 106 - "print_status"
Cohesion: 0.20
Nodes (3): TestPrintStatus, TestPrintStatus, print_status()

### Community 107 - "collect_all_nodes"
Cohesion: 0.14
Nodes (8): TestExtractPromotions, collect_all_nodes(), _ensure_mutation_fields(), extract_promotions(), api_nodes(), api_stream(), event_generator(), _node_snapshot_json_safe()

### Community 108 - "UnifiedSystemCluster"
Cohesion: 0.14
Nodes (4): TestUnifiedSystemCluster, TestUSCConfig, UnifiedSystemCluster, USCConfig

### Community 109 - "EphemeralHost"
Cohesion: 0.15
Nodes (3): EphemeralHost, Job, _when()

### Community 111 - "main.py"
Cohesion: 0.08
Nodes (8): install(), ConfigStore, state_directory(), StoredToken, TokenStore, _arguments(), _main(), _factory()

### Community 112 - "LoadMonitor"
Cohesion: 0.14
Nodes (3): LoadMonitor, LoadSample, _link_rate()

### Community 116 - "Cluster"
Cohesion: 0.20
Nodes (16): test_balance_owners_are_snapshotted_and_persisted(), scenario(), _assignment(), Cluster, send(), scenario(), hanging(), scenario() (+8 more)

### Community 120 - "db.yaml"
Cohesion: 0.12
Nodes (16): build, command, timeout, check_health, command, timeout, emergency, action (+8 more)

### Community 121 - "lifecycle.py"
Cohesion: 0.16
Nodes (5): local_mutation_apply_branch(), _node_has_usd_operator_role(), LifecyclePhase, ServiceUpdateFlow, ServiceUpdateOutcome

### Community 124 - "shows.py"
Cohesion: 0.15
Nodes (6): catalog(), _data(), _inputs(), run(), _segments(), ShowError

### Community 127 - "package.py"
Cohesion: 0.16
Nodes (10): _add_text(), main(), _name(), _pip(), _platforms(), _project(), _requirements(), _standalone_python() (+2 more)

### Community 129 - "mount"
Cohesion: 0.28
Nodes (15): esc(), hexBytes(), mount(), api(), append(), loadFieldNames(), loop(), restart() (+7 more)

### Community 130 - "dissect_ncp_fragment"
Cohesion: 0.17
Nodes (8): Dissection, _command(), _command_text(), dissect_ncp_fragment(), dissect_sp(), _header(), _malformed(), _sp_payload()

### Community 132 - "node/capture.py"
Cohesion: 0.17
Nodes (6): _compare(), _equal(), _Literal, register(), show(), _wake()

### Community 134 - "_format_uptime"
Cohesion: 0.22
Nodes (3): TestFormatUptime, TestFormatUptime, _format_uptime()

### Community 136 - "fake.yaml"
Cohesion: 0.14
Nodes (13): build, command, check_health, command, dependencies, emergency, action, name (+5 more)

### Community 137 - "_bar"
Cohesion: 0.23
Nodes (3): TestBar, TestBar, _bar()

### Community 138 - "RevokeEndorsementRequest"
Cohesion: 0.16
Nodes (3): TestRevokeEndorsement, RevokeEndorsementRequest, RevokeEndorsementResponse

### Community 139 - "test_coverage_web.py"
Cohesion: 0.21
Nodes (4): TestGetStateReason, TestInvalidateSnapshotCache, _get_state_reason(), invalidate_snapshot_cache()

### Community 140 - "packets.py"
Cohesion: 0.20
Nodes (7): build(), checksum(), decapsulate_ecn(), icmp_unreachable(), PacketError, parse(), with_ecn()

### Community 143 - "NCPProtocol"
Cohesion: 0.17
Nodes (3): create_protocol(), run_server(), NCPProtocol

### Community 145 - "_router"
Cohesion: 0.13
Nodes (10): _router(), test_web_completion_follows_the_token_profile(), test_web_config_text(), test_web_console_respects_the_token_profile(), admin_session(), cli(), test_web_forms_cover_every_node_and_commit(), test_web_requires_a_token() (+2 more)

### Community 148 - "_compute_reference_names"
Cohesion: 0.19
Nodes (4): TestComputeReferenceNames, _collect_sticky(), _compute_reference_names(), _run_preemption()

### Community 154 - "test_yaml_config.py"
Cohesion: 0.15
Nodes (4): test_dev_addresses(), test_readable_names_become_labels(), test_spec_roles_are_kept(), test_unknown_role_is_refused()

### Community 158 - "MutationView"
Cohesion: 0.16
Nodes (3): MutationView, PreparationView, ServiceView

### Community 159 - "sys"
Cohesion: 0.09
Nodes (6): TestCloseWriter, _exchange(), get_status(), _get_status_tcp(), _get_status_unix(), close_writer()

### Community 163 - "ServiceAreaView"
Cohesion: 0.16
Nodes (3): ServiceAreaView, UscView, UsdView

### Community 165 - "NCPPacket"
Cohesion: 0.16
Nodes (3): NCPCommand, NCPData, NCPPacket

### Community 166 - "sys/tables.py"
Cohesion: 0.23
Nodes (3): NodeAccess, Role, NodeEndorsementPacket

### Community 168 - "test_transmutation_dynamic.py"
Cohesion: 0.28
Nodes (3): TestDynamicTransmutation, dynamic_service_effective_reference_load(), dynamic_transmutation_delay_scale()

### Community 169 - "ServiceConfig"
Cohesion: 0.20
Nodes (3): PreparationConfig, ServiceConfig, test_dependencies_wait_for_another_node()

### Community 170 - "MutationConfig"
Cohesion: 0.20
Nodes (4): MutationConfig, test_a_deleted_mutation_is_retired_and_its_hosts_unbuild(), test_attached_files_travel_signed_and_land_in_files_dir(), test_mutation_service_outside_catalogue_refused()

### Community 172 - "bundle-install.sh"
Cohesion: 0.52
Nodes (6): die(), info(), python_ok(), bundle-install.sh script, success(), warn()

### Community 173 - "install.sh"
Cohesion: 0.52
Nodes (6): die(), info(), python_ok(), install.sh script, success(), warn()

### Community 177 - "db.sh"
Cohesion: 0.67
Nodes (5): check(), db.sh script, start(), stop(), stop_replicator()

### Community 178 - "demo-vip/client.py"
Cohesion: 0.53
Nodes (3): connect(), main(), stamp()

### Community 179 - "uninstall.sh"
Cohesion: 0.60
Nodes (5): die(), info(), uninstall.sh script, success(), warn()

### Community 188 - "BitVec"
Cohesion: 0.04
Nodes (3): BitVec, BitEncoder, FrameEncoder

### Community 222 - "test_local_console_keys"
Cohesion: 0.67
Nodes (3): test_local_console_keys(), press(), _run_key()

## Knowledge Gaps
- **1 isolated node(s):** `USMD-RDSH`
  These have ≤1 connection - possible missing edges. (Counts symbols only; 2427 node(s) total have ≤1 connection when file, concept and rationale nodes are included.)
- **114 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `Node` connect `Node` to `usmd_rdsh/node/node.py`, `Value`, `.node_id`, `Reader`, `now_ms`, `_NodeSpContext`, `MutationProperties`, `.event`, `runtime.py`, `node/ephemeral.py`, `Plan`, `VlanLinks`, `test_cli.py`, `ipaddress`, `test_authority_services.py`, `.management_plans`, `asyncio`, `test_operators.py`, `ServiceRunner`, `test_management.py`, `parameter`, `exposure.py`, `test_ephemeral.py`, `test_balance.py`, `.call`, `main.py`, `LoadMonitor`, `.start_sp`, `.service_environment`, `UscProperties`, `.rekey`?**
  _High betweenness centrality (0.092) - this node is a cross-community bridge._
- **Are the 34 inferred relationships involving `Node` (e.g. with `BalanceHost` and `Plan`) actually correct?**
  _`Node` has 34 INFERRED edges - model-reasoned connections that need verification._
- **What connects `USMD-RDSH` to the rest of the system?**
  _1 weakly-connected nodes found - possible missing edges._
- **Should `Result` be split into smaller, more focused modules?**
  _Cohesion score 0.04130605822187254 - nodes in this community are weakly interconnected._
- **Why does `NodeRole` connect `NodeRole` to `Result`, `TestNodeRole`, `RequestVoteResponse`, `lifecycle.py`, `should_grant_vote`, `NcpFrame`, `TestNodeEndorsementList`, `NodeConfig`, `_make_daemon`, `.generate`, `test_coverage_utils.py`, `_make_qm`?**
  _High betweenness centrality (0.024) - this node is a cross-community bridge._
- **Are the 55 inferred relationships involving `Result` (e.g. with `TestResultAll` and `TestResultErr`) actually correct?**
  _`Result` has 55 INFERRED edges - model-reasoned connections that need verification._
- **Should `Result` be split into smaller, more focused modules?**
  _Cohesion score 0.02893645262983242 - nodes in this community are weakly interconnected._