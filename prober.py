from __future__ import annotations

import argparse
import contextlib
import json
import sys
import config

# CVE-2025-2588

from library import (
    get_repo,
    get_osv_schema,
    get_osv_enriched_data,
    enrich_nvd_with_advisories,
    get_github_data,
    extract_cve_data,
    process_github_references_prober,
    infer_github_repo,
    _has_fix_candidate_url,
    fallback_find_github_fix_candidates,
    generate_vulnerability_response,
    parse_llm_json_response,
    list_supported_models,
)


def get_vulnerability_fix_data(
    cve_id,
    github_token,
    ai_model,
    source,
    model_override=None,
    reasoning_effort=None,
    base_url=None,
    enable_enrichment=True,
):
    """
    Fetch OSV/NVD schema, expand advisory aliases (Tier 1), run scoped GitHub repo fallback
    when no commit/PR is linked (Tier 2), and extract vulnerability fix information via LLM.
    """
    references = []
    git_repo_url = None
    cve_desc = "No description available"
    extra_descriptions = []
    aliases = []
    known_fixed_versions = []
    known_last_affected = []
    published_date = ""
    tiers_used = []

    if source == "osv":
        if enable_enrichment:
            enriched = get_osv_enriched_data(cve_id, github_token=github_token, expand_aliases=True)
            if not enriched:
                print(f"Error: Could not retrieve OSV record for {cve_id}", file=sys.stderr)
                return {}
            git_repo_url = enriched["git_repo_url"]
            cve_desc = enriched["cve_desc"]
            extra_descriptions = enriched["extra_descriptions"]
            references = enriched["references"]
            aliases = enriched["aliases"]
            known_fixed_versions = enriched["fixed_versions"]
            known_last_affected = enriched["last_affected_versions"]
            published_date = enriched.get("published_date") or ""
            tiers_used.extend(enriched["tiers_used"])
        else:
            osv_data = get_osv_schema(cve_id)
            if not osv_data:
                print(f"Error: Could not retrieve OSV record for {cve_id}", file=sys.stderr)
                return {}
            git_repo_url = get_repo(osv_data)
            cve_desc = osv_data.get("details", "No description available")
            references = osv_data.get("references", []) or []
    elif source == "nvd":
        cve_desc, nvd_refs = extract_cve_data(cve_id)
        if cve_desc is None and nvd_refs is None:
            print(f"Error: Could not retrieve NVD record for {cve_id}", file=sys.stderr)
            return {}
        cve_desc = cve_desc or "No description available"
        references = nvd_refs or []
        if enable_enrichment:
            nvd_enriched = enrich_nvd_with_advisories(cve_id, cve_desc, references, github_token=github_token)
            extra_descriptions = nvd_enriched["extra_descriptions"]
            references = nvd_enriched["references"]
            aliases = nvd_enriched["aliases"]
            known_fixed_versions = nvd_enriched["fixed_versions"]
            known_last_affected = nvd_enriched["last_affected_versions"]
            if nvd_enriched["git_repo_url"]:
                git_repo_url = nvd_enriched["git_repo_url"]
            tiers_used.extend(nvd_enriched["tiers_used"])
    else:
        print(f"Error: Unsupported source '{source}'. Use 'osv' or 'nvd'.", file=sys.stderr)
        return {}

    pages_text, links, analysed_pages, general_references = process_github_references_prober(
        references, github_token
    )
    pages_text.append(f"[Primary {source.upper()} Description for {cve_id}]\n{cve_desc}")
    pages_text.extend(extra_descriptions)

    if known_fixed_versions:
        pages_text.append(f"[Known Fixed Versions from Advisories]: {known_fixed_versions}")

    if not pages_text:
        print(f"Error: No issues or pull request URLs found in the references for {cve_id}", file=sys.stderr)
        return {}

    analysed_pages = list(analysed_pages)

    for url in links:
        print("Referenced link:", url)
        issue_title, issue_body, comments, commit_info = get_github_data(url, github_token)
        pages_text.extend([url, issue_title, issue_body, comments, commit_info])

    # Tier 2 fallback: only if Tier 1 + timeline links found no GitHub commit or PR URL
    if enable_enrichment and not _has_fix_candidate_url(analysed_pages + list(links)):
        owner_repo = infer_github_repo(git_repo_url, references)
        if owner_repo:
            owner, repo_name = owner_repo
            if not git_repo_url:
                git_repo_url = f"https://github.com/{owner}/{repo_name}"
            combined_desc = "\n".join([cve_desc] + extra_descriptions)
            issue_context = "\n".join(str(p) for p in pages_text[:10])
            t2_pages, t2_urls, t2_tiers = fallback_find_github_fix_candidates(
                owner=owner,
                repo=repo_name,
                cve_id=cve_id,
                aliases=aliases,
                cve_desc=combined_desc,
                fixed_versions=known_fixed_versions,
                last_affected_versions=known_last_affected,
                github_token=github_token,
                published_date=published_date,
                context_text=issue_context,
            )
            pages_text.extend(t2_pages)
            for u in t2_urls:
                if u not in analysed_pages:
                    analysed_pages.append(u)
            tiers_used.extend(t2_tiers)

    try:
        ai_response, resolved_provider, resolved_model = generate_vulnerability_response(
            pages_text,
            ai_model=ai_model,
            model_override=model_override,
            reasoning_effort=reasoning_effort,
            base_url=base_url,
        )
    except ValueError as err:
        print(f"Error: {err}", file=sys.stderr)
        return {}

    parsed = parse_llm_json_response(ai_response)
    if not parsed:
        print(
            f"[WARN] Could not parse structured JSON from {resolved_provider}/{resolved_model} response.",
            file=sys.stderr,
        )

    ai_gen_vulnerablity_desc = parsed.get("vulnerability_details")
    repo = parsed.get("repo")
    fix_commit = parsed.get("fix_commit")
    fixed_versions = parsed.get("fixed_versions")
    fix_exists = parsed.get("fix_exists")
    vulnerable_artifacts = parsed.get("vulnerable_artifacts")

    return {
        "cve_id": cve_id,
        "aliases": aliases,
        "ai_provider": resolved_provider,
        "ai_model": resolved_model,
        "enrichment_tiers_used": tiers_used,
        "prober-generated-cve-desc": ai_gen_vulnerablity_desc,
        "prober-predicted-repo": repo,
        "osv_cve_desc": cve_desc,
        "osv-git-repo": git_repo_url,
        "analysed_pages": analysed_pages,
        "fix_commits": fix_commit,
        "fixed_versions": fixed_versions,
        "fix_exists": fix_exists,
        "vulnerable_artifacts": vulnerable_artifacts,
    }


def _print_supported_models():
    print("Supported AI models and aliases for --ai-model:\n")
    for entry in list_supported_models():
        aliases = ", ".join(entry["aliases"])
        print(f"  [{entry['provider']}] default={entry['default_model']}")
        print(f"    aliases: {aliases}")
        print(f"    auth   : {entry['auth']}\n")


def main():
    """Main function to handle command-line arguments and process a CVE."""
    parser = argparse.ArgumentParser(
        description="Fetch CVE details from OSV/NVD and analyze related GitHub references with multiple LLM backends."
    )
    parser.add_argument("--cve", help="CVE ID (e.g., CVE-2025-23217)")
    parser.add_argument("--source", default="osv", choices=["osv", "nvd"], help="Data source to use (default: osv)")
    parser.add_argument(
        "--ai-model",
        help=(
            "AI provider or model name (e.g. openai, gpt-5.6, gpt-6-sol, gpt-6-astra, "
            "claude, claude-opus-5-5, claude-opus-4-8, gemini, carbon, argon, "
            "gemini-4-carbon, gemini-4-argon, sec-gemini, sg-carbon, sg-argon, qwen4, local)"
        ),
    )
    parser.add_argument("--model", help="Optional explicit model ID override for the chosen provider")
    parser.add_argument(
        "--reasoning-effort",
        choices=["none", "low", "medium", "high", "xhigh"],
        help="Optional reasoning effort override for reasoning models",
    )
    parser.add_argument(
        "--base-url",
        help="Optional OpenAI-compatible base URL (e.g. http://127.0.0.1:8000/v1 for local vLLM/Qwen4)",
    )
    parser.add_argument(
        "--no-enrich",
        action="store_true",
        help="Disable Tier 1 alias/advisory expansion and Tier 2 repo fallback (baseline Prober-M1 mode)",
    )
    parser.add_argument("--json", action="store_true", help="Print output as formatted JSON")
    parser.add_argument("--list-models", action="store_true", help="List supported models, aliases, and auth status")

    args = parser.parse_args()

    if args.list_models:
        _print_supported_models()
        return

    if not args.cve or not args.ai_model:
        parser.error("--cve and --ai-model are required (unless --list-models is specified).")

    call_kwargs = dict(
        model_override=args.model,
        reasoning_effort=args.reasoning_effort,
        base_url=args.base_url,
        enable_enrichment=not args.no_enrich,
    )

    if args.json:
        with contextlib.redirect_stdout(sys.stderr):
            response_data = get_vulnerability_fix_data(
                args.cve,
                config.AppConfig.GITHUB_TOKEN,
                args.ai_model,
                args.source,
                **call_kwargs,
            )
    else:
        response_data = get_vulnerability_fix_data(
            args.cve,
            config.AppConfig.GITHUB_TOKEN,
            args.ai_model,
            args.source,
            **call_kwargs,
        )

    if response_data:
        if args.json:
            print(json.dumps(response_data, indent=2))
        else:
            print("\n--- Extracted CVE Information ---")
            print(response_data)
    else:
        if args.json:
            print("{}")
        else:
            print("No relevant data found.")


if __name__ == "__main__":
    main()


