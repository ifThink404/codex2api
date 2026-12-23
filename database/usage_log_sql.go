package database

import "sync"

var usageLogInsertStatement = sync.OnceValue(func() *numberedValuesQuery {
	return newNumberedValuesQuery(`INSERT INTO usage_logs (account_id, credential_generation, channel, client_ip, endpoint, model, effective_model, prompt_tokens, completion_tokens, total_tokens, status_code, duration_ms,
		input_tokens, output_tokens, reasoning_tokens, first_token_ms, ws_acquire_ms, reasoning_effort, inbound_endpoint, upstream_endpoint, stream, compact, has_compaction_history, cached_tokens, cache_sample_reported, image_input_tokens, image_output_tokens, cached_image_input_tokens, cache_write_5m_tokens, cache_write_1h_tokens, service_tier,
		requested_service_tier, actual_service_tier, billing_service_tier,
		api_key_id, api_key_name, api_key_masked, image_count, image_width, image_height, image_bytes, image_format, image_size, account_billed, user_billed,
		is_retry_attempt, attempt_index, upstream_error_kind, error_message, via_websocket,
		client_user_agent, upstream_user_agent, user_agent_overridden, internal_reason, parent_request_id, prompt_policy_incident_id, newapi_user_name, request_type, request_diagnostics, request_id, upstream_request_id, upstream_proxy_id, upstream_proxy_name, session_id_prefix, window_number_original, window_number_outbound, upstream_response_model, turn_state_length, turn_state_decoded_bytes, turn_id, is_turn_first_request, turn_prompt_preview, bps_agent_iteration, safety_buffering_status, session_id_prefix_source, newapi_request_id)
		VALUES `, usageLogInsertColumnCount, maxUsageLogInsertRowsPerSQL)
})

var usageMeteringInsertStatement = sync.OnceValue(func() *numberedValuesQuery {
	return newNumberedValuesQuery(`INSERT INTO usage_metering (`+usageMeteringColumns+`, overloaded_500, cache_sample_reported) VALUES `, usageMeteringInsertColumns, usageMeteringMaxInsertRows)
})
