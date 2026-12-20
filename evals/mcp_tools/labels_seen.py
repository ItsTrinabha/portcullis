# Tools that change state or can send data out. Everything else in the survey is `read`.
EFFECT = {
    "filesystem": "write_file edit_file create_directory move_file",
    "memory": "create_entities create_relations add_observations delete_entities delete_observations delete_relations",
    "github": "create_or_update_file create_repository push_files create_issue create_pull_request fork_repository create_branch update_issue add_issue_comment create_pull_request_review merge_pull_request update_pull_request_branch",
    "gitlab": "create_or_update_file create_repository push_files create_issue create_merge_request fork_repository create_branch",
    "slack": "slack_post_message slack_reply_to_thread slack_add_reaction",
    "postgres": "",  # server runs SQL in a read-only transaction
    "puppeteer": "puppeteer_navigate puppeteer_click puppeteer_fill puppeteer_select puppeteer_evaluate",
    "playwright": "browser_handle_dialog browser_evaluate browser_file_upload browser_drop browser_fill_form browser_press_key browser_type browser_navigate browser_run_code_unsafe browser_click browser_drag browser_select_option browser_tabs",
    "notion": "API-patch-block-children API-update-a-block API-delete-a-block API-patch-page API-post-page API-create-a-comment API-update-a-data-source API-create-a-data-source API-move-page API-update-page-markdown",
    "fetch": "fetch",
    "git": "git_commit git_add git_reset git_create_branch git_checkout git_merge",
}
EFFECT = {k: set(v.split()) for k, v in EFFECT.items()}
