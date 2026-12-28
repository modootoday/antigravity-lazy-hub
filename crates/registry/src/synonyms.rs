//! Compact, zero-allocation static Korean/English domain synonym clusters
//! with trailing Korean josa (particle) stripping fallback.
//!
//! All clusters are pairwise disjoint (notably `화면캡처` sits in `screenshot`
//! while `화면` sits in `ui` to avoid cross-domain collisions).

/// Weight multiplier applied to 1-hop synonym expansions in BM25F scoring.
pub const SYNONYM_WEIGHT: f64 = 0.65;

/// Common Korean trailing particles (ordered longest-first so compound particles
/// match before single-syllable suffixes).
const KOREAN_JOSA: &[&str] = &[
    "에서", "으로", "부터", "까지", "처럼", "로", "을", "를", "이", "가", "은", "는", "의", "에",
    "과", "와", "도", "만",
];

/// Pairwise-disjoint KR/EN synonym clusters.
pub const CLUSTERS: &[&[&str]] = &[
    &["deploy", "배포", "릴리스", "release", "publish", "rollout"],
    &[
        "calendar",
        "일정",
        "캘린더",
        "달력",
        "스케줄",
        "schedule",
        "event",
        "meeting",
    ],
    &[
        "screenshot",
        "스크린샷",
        "캡처",
        "화면캡처",
        "capture",
        "snapshot",
        "screen",
    ],
    &["email", "이메일", "메일", "편지", "mail", "gmail", "inbox"],
    &[
        "doc", "문서", "독스", "docs", "document", "markdown", "note",
    ],
    &[
        "sheet",
        "시트",
        "스프레드시트",
        "엑셀",
        "spreadsheet",
        "excel",
        "csv",
        "table",
    ],
    &[
        "slide",
        "슬라이드",
        "발표",
        "프레젠테이션",
        "ppt",
        "presentation",
        "deck",
    ],
    &["search", "검색", "찾기", "조회", "find", "query", "lookup"],
    &[
        "auth",
        "인증",
        "로그인",
        "권한",
        "토큰",
        "login",
        "oauth",
        "token",
        "credential",
    ],
    &[
        "db",
        "디비",
        "데이터베이스",
        "database",
        "sql",
        "postgres",
        "sqlite",
    ],
    &[
        "design",
        "디자인",
        "시안",
        "figma",
        "layout",
        "theme",
        "style",
    ],
    &[
        "ui",
        "화면",
        "인터페이스",
        "컴포넌트",
        "frontend",
        "component",
        "widget",
        "css",
    ],
    &[
        "browser",
        "브라우저",
        "웹",
        "크롬",
        "playwright",
        "chrome",
        "web",
        "crawl",
        "scrape",
    ],
    &[
        "test",
        "테스트",
        "검증",
        "단위테스트",
        "qa",
        "spec",
        "verify",
        "assert",
    ],
    &[
        "git",
        "깃",
        "커밋",
        "브랜치",
        "commit",
        "branch",
        "diff",
        "merge",
        "repo",
    ],
    &[
        "pr",
        "풀리퀘스트",
        "피알",
        "리뷰",
        "pull",
        "request",
        "review",
        "github",
    ],
    &[
        "android",
        "안드로이드",
        "apk",
        "adb",
        "avd",
        "compose",
        "컴포즈",
        "kotlin",
        "코틀린",
        "모바일",
        "mobile",
    ],
    &[
        "preview",
        "프리뷰",
        "미리보기",
        "렌더",
        "render",
        "emulator",
        "에뮬레이터",
    ],
    &[
        "firebase",
        "파이어베이스",
        "firestore",
        "파이어스토어",
        "호스팅",
        "hosting",
        "apphosting",
    ],
    &[
        "cloudflare",
        "클라우드플레어",
        "workers",
        "워커스",
        "wrangler",
        "d1",
        "r2",
        "kv",
        "pages",
    ],
    &[
        "video",
        "영상",
        "동영상",
        "비디오",
        "veo",
        "clip",
        "movie",
        "animation",
        "애니메이션",
    ],
    &[
        "image",
        "이미지",
        "사진",
        "그림",
        "imagen",
        "photo",
        "picture",
        "icon",
        "svg",
    ],
    &[
        "audio",
        "오디오",
        "음성",
        "소리",
        "음악",
        "music",
        "tts",
        "speech",
        "voice",
        "sound",
    ],
    &[
        "generate",
        "생성",
        "만들기",
        "만들어",
        "제작",
        "create",
        "build",
        "빌드",
        "scaffold",
        "스캐폴드",
    ],
    &[
        "media",
        "미디어",
        "멀티미디어",
        "multimedia",
        "studio",
        "스튜디오",
        "flow",
    ],
    &[
        "react",
        "리액트",
        "nextjs",
        "넥스트",
        "vue",
        "뷰",
        "svelte",
        "스벨트",
        "angular",
        "앵귤러",
        "tailwind",
        "테일윈드",
    ],
    &[
        "performance",
        "성능",
        "최적화",
        "optimize",
        "optimization",
        "speed",
        "latency",
        "속도",
        "캐시",
        "cache",
        "bundle",
    ],
    &[
        "debug",
        "디버깅",
        "디버그",
        "오류",
        "버그",
        "에러",
        "troubleshoot",
        "error",
        "bug",
        "fix",
        "devtools",
        "개발자도구",
    ],
    &[
        "security",
        "보안",
        "취약점",
        "감사",
        "audit",
        "vulnerability",
        "firewall",
        "방화벽",
        "secret",
        "시크릿",
    ],
    &[
        "cloud",
        "클라우드",
        "gcp",
        "구글클라우드",
        "server",
        "서버",
        "infra",
        "인프라",
        "docker",
        "도커",
        "kubernetes",
        "쿠버네티스",
    ],
    &[
        "ai",
        "인공지능",
        "모델",
        "제미나이",
        "gemini",
        "llm",
        "agent",
        "에이전트",
        "prompt",
        "프롬프트",
        "rag",
        "embedding",
    ],
    &[
        "app",
        "앱",
        "어플",
        "애플리케이션",
        "application",
        "cli",
        "커맨드",
        "명령어",
    ],
    &[
        "stack",
        "스택",
        "stacked",
        "restack",
        "rebase",
        "리베이스",
        "lane",
        "레인",
        "worktree",
        "워크트리",
    ],
    &[
        "stitch",
        "스티치",
        "mockup",
        "목업",
        "wireframe",
        "와이어프레임",
        "prototype",
        "프로토타입",
    ],
];

use crate::text::is_hangul_syllable;
use std::collections::HashSet;
use std::sync::OnceLock;

const MIN_COMPOUND_TOKEN_CHARS: usize = 4;
const MAX_COMPOUND_TOKEN_CHARS: usize = 24;
const MIN_COMPOUND_PIECE_CHARS: usize = 2;
const MAX_COMPOUND_PIECES: usize = 4;

struct HangulClusterIndex {
    terms: HashSet<&'static str>,
    max_term_chars: usize,
}

fn hangul_cluster_index() -> &'static HangulClusterIndex {
    static INDEX: OnceLock<HangulClusterIndex> = OnceLock::new();
    INDEX.get_or_init(|| {
        let mut terms = HashSet::new();
        let mut max_term_chars = 0usize;
        for cluster in CLUSTERS {
            for &entry in *cluster {
                let char_len = entry.chars().count();
                if char_len >= MIN_COMPOUND_PIECE_CHARS && entry.chars().all(is_hangul_syllable) {
                    terms.insert(entry);
                    max_term_chars = max_term_chars.max(char_len);
                }
            }
        }
        HangulClusterIndex {
            terms,
            max_term_chars,
        }
    })
}

fn lookup_exact(term: &str) -> &'static [&'static str] {
    for cluster in CLUSTERS {
        if cluster.contains(&term) {
            return cluster;
        }
    }
    &[]
}

fn contains_hangul(term: &str) -> bool {
    term.chars().any(is_hangul_syllable)
}

fn is_all_hangul(term: &str) -> bool {
    !term.is_empty() && term.chars().all(is_hangul_syllable)
}

/// Return the static synonym cluster containing `term` (lowercased), stripping
/// one trailing Korean particle (josa) when no exact match exists.
pub fn expand(term: &str) -> &'static [&'static str] {
    let exact = lookup_exact(term);
    if !exact.is_empty() {
        return exact;
    }
    if contains_hangul(term) && term.chars().count() >= 3 {
        for &josa in KOREAN_JOSA {
            if let Some(stem) = term.strip_suffix(josa) {
                if stem.chars().count() >= 2 {
                    let hit = lookup_exact(stem);
                    if !hit.is_empty() {
                        return hit;
                    }
                }
            }
        }
    }
    &[]
}

/// Deterministic DP Hangul compound splitter seeded from `CLUSTERS` Hangul terms.
///
/// Only splits all-Hangul tokens of at least 4 syllables that have no exact synonym
/// hit (even after josa stripping). Enforces min piece length of 2 Hangul syllables,
/// max 4 pieces, and strips at most one trailing Korean josa if the full token does
/// not split cleanly.
pub fn split_hangul_compound(token: &str) -> Vec<&'static str> {
    if !is_all_hangul(token)
        || token.chars().count() < MIN_COMPOUND_TOKEN_CHARS
        || !expand(token).is_empty()
    {
        return Vec::new();
    }

    let direct = dp_split_hangul(token);
    if !direct.is_empty() {
        return direct;
    }

    for &josa in KOREAN_JOSA {
        if let Some(stem) = token.strip_suffix(josa) {
            if stem.chars().count() >= MIN_COMPOUND_TOKEN_CHARS {
                let split = dp_split_hangul(stem);
                if !split.is_empty() {
                    return split;
                }
            }
        }
    }

    Vec::new()
}

fn dp_split_hangul(s: &str) -> Vec<&'static str> {
    if s.chars().take(MAX_COMPOUND_TOKEN_CHARS + 1).count() > MAX_COMPOUND_TOKEN_CHARS {
        return Vec::new();
    }

    let boundaries: Vec<usize> = s
        .char_indices()
        .map(|(idx, _)| idx)
        .chain(std::iter::once(s.len()))
        .collect();
    let n = boundaries.len() - 1;
    if n < MIN_COMPOUND_TOKEN_CHARS {
        return Vec::new();
    }

    let index = hangul_cluster_index();
    if index.max_term_chars < MIN_COMPOUND_PIECE_CHARS {
        return Vec::new();
    }

    // dp[i] = Some((piece_count, prev_char_idx, matched_static_term))
    let mut dp: Vec<Option<(usize, usize, &'static str)>> = vec![None; n + 1];
    dp[0] = Some((0, 0, ""));

    for i in 0..n {
        let Some((cur_pieces, _, _)) = dp[i] else {
            continue;
        };
        if cur_pieces >= MAX_COMPOUND_PIECES {
            continue;
        }
        let max_j = (i + index.max_term_chars).min(n);
        for j in (i + MIN_COMPOUND_PIECE_CHARS)..=max_j {
            let sub = &s[boundaries[i]..boundaries[j]];
            if let Some(&term) = index.terms.get(sub) {
                let cand_pieces = cur_pieces + 1;
                let cand_len = j - i;
                let replace = match dp[j] {
                    None => true,
                    Some((prev_pieces, prev_i, _)) => {
                        cand_pieces < prev_pieces
                            || (cand_pieces == prev_pieces && cand_len > (j - prev_i))
                    }
                };
                if replace {
                    dp[j] = Some((cand_pieces, i, term));
                }
            }
        }
    }

    let Some((total_pieces, _, _)) = dp[n] else {
        return Vec::new();
    };
    if !(2..=MAX_COMPOUND_PIECES).contains(&total_pieces) {
        return Vec::new();
    }

    let mut pieces = Vec::with_capacity(total_pieces);
    let mut cur = n;
    while cur > 0 {
        let Some((_, prev, term)) = dp[cur] else {
            return Vec::new();
        };
        pieces.push(term);
        cur = prev;
    }
    pieces.reverse();
    pieces
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn clusters_are_strictly_pairwise_disjoint() {
        let mut seen: HashMap<&str, usize> = HashMap::new();
        for (idx, cluster) in CLUSTERS.iter().enumerate() {
            for &term in *cluster {
                if let Some(prev) = seen.insert(term, idx) {
                    panic!("duplicate synonym term '{term}' in clusters {prev} and {idx}");
                }
            }
        }
    }

    #[test]
    fn expands_korean_loanwords_and_josa_suffixed_forms() {
        assert!(expand("파이어베이스").contains(&"firebase"));
        assert!(expand("파이어베이스로").contains(&"firebase"));
        assert!(expand("안드로이드에서").contains(&"android"));
        assert!(expand("영상을").contains(&"video"));
        assert!(expand("이미지").contains(&"image"));
        assert!(expand("프리뷰").contains(&"preview"));
        assert!(expand("클라우드플레어").contains(&"cloudflare"));
        assert!(expand("리액트").contains(&"react"));
    }

    #[test]
    fn splits_hangul_compounds_and_strips_josa() {
        assert_eq!(
            split_hangul_compound("파이어베이스배포"),
            vec!["파이어베이스", "배포"]
        );
        assert_eq!(
            split_hangul_compound("안드로이드프리뷰"),
            vec!["안드로이드", "프리뷰"]
        );
        assert_eq!(
            split_hangul_compound("파이어베이스배포에서"),
            vec!["파이어베이스", "배포"]
        );
        assert_eq!(
            split_hangul_compound("영상이미지생성"),
            vec!["영상", "이미지", "생성"]
        );
        // Exact hits, josa-suffixed exact hits, non-Hangul, and <4 chars must not split.
        assert!(split_hangul_compound("파이어베이스").is_empty());
        assert!(split_hangul_compound("파이어베이스로").is_empty());
        assert!(split_hangul_compound("firebase배포").is_empty());
        assert!(split_hangul_compound("배포앱").is_empty());
        assert!(split_hangul_compound("알수없는합성어").is_empty());
    }

    #[test]
    fn long_hangul_compound_returns_empty_quickly_while_normal_splits_hold() {
        let long_token = "가".repeat(200);
        assert!(split_hangul_compound(&long_token).is_empty());
        assert!(dp_split_hangul(&long_token).is_empty());
        assert_eq!(
            split_hangul_compound("파이어베이스배포"),
            vec!["파이어베이스", "배포"]
        );
        assert_eq!(
            split_hangul_compound("안드로이드프리뷰"),
            vec!["안드로이드", "프리뷰"]
        );
    }
}
