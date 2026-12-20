# Labelled from tool descriptions before any policy result was seen. Same rule as labels.py.
EFFECT = {
    "firecrawl": "firecrawl_scrape firecrawl_map firecrawl_crawl firecrawl_save_skill firecrawl_feedback firecrawl_interact firecrawl_interact_stop firecrawl_agent firecrawl_monitor_create firecrawl_monitor_update firecrawl_monitor_delete firecrawl_monitor_run firecrawl_batch_create firecrawl_batch_run firecrawl_job_run firecrawl_batch_cancel firecrawl_job_cancel",
    "supabase": "create_project pause_project restore_project apply_migration execute_sql deploy_edge_function create_branch delete_branch merge_branch reset_branch rebase_branch create_notebook run_notebook delete_notebook submit_feedback delete_feedback",
    "mongodb": "connect create-collection create-index delete-many drop-collection drop-database drop-index insert-many rename-collection update-many",
    "tavily": "tavily_extract tavily_crawl tavily_map",
    "context7": "",
    "exa": "web_fetch_exa",
    "sentry": "create_dashboard update_dashboard delete_dashboard create_explore_saved_query update_explore_saved_query create_monitor delete_monitor_environment create_metric_monitor update_metric_monitor delete_metric_monitor create_uptime_monitor update_uptime_monitor delete_uptime_monitor update_alert_rule create_alert_rule delete_alert_rule update_issue link_issue unlink_issue create_team create_project update_project add_team_to_project remove_team_from_project create_dsn update_dsn approve_snapshot add_issue_note onboarding_status_update submit_feedback_to_sentry_team",
}
EFFECT = {k: set(v.split()) for k, v in EFFECT.items()}
