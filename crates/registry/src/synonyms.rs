//! Compact, zero-allocation static Korean/English domain synonym clusters.
//!
//! All 16 clusters are pairwise disjoint (notably `화면캡처` sits in `screenshot`
//! while `화면` sits in `ui` to avoid cross-domain collisions).

/// Weight multiplier applied to 1-hop synonym expansions in BM25F scoring.
pub const SYNONYM_WEIGHT: f64 = 0.65;

/// Disjoint KR/EN synonym clusters.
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
];

/// Return the static synonym cluster containing `term` (lowercased), or an empty slice.
pub fn expand(term: &str) -> &'static [&'static str] {
    for cluster in CLUSTERS {
        if cluster.contains(&term) {
            return cluster;
        }
    }
    &[]
}
