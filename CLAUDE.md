# jamesccupps.github.io: notes for Claude Code

James's GitHub Pages user site. No one chat owns this repository: whichever chat works on it reads this first, and
keeps it current.

## Start here

- `git pull` first. A daily job commits to `main` (the sitemap dates, below).
- James works on `main` and has allowed pushing to it directly. Commit as
  `James Cupps <148652101+jamesccupps@users.noreply.github.com>`.

## What is here, and what isn't

- `index.html`: the hub, the DOS-terminal page ("CUPPS.EXE"). The page text is plain HTML, so search engines read it
  without running the script; the terminal is built on top of it.
- `p2/index.html`: the APOGEE P2 (Protocol II) technical reference. The old addresses `/protocol.html` and
  `/security.html` are gone on purpose (they 404); `/p2/` replaced them.
- `PPCL/`, `HVACTrend/`, `Light-Beam/`: the project pages for repositories that don't publish their own site. GitHub
  Pages serves `/<repo>/` from that repository when it has Pages turned on, and falls through to this repository's
  folder of the same name otherwise. If one of those repositories ever turns on its own Pages, its site replaces the
  folder here: move the page there and delete the folder.
- Every other project page (`/Slate/`, `/NoteForge/`, `/Wetbulb/`, `/Reef/`, the two games `/PocketMaine/` and
  `/EightFold/`, and the rest) is published from its own
  repository and edited there, not here. Only its entry in `sitemap.xml` lives here.
  `/Airflow-Lab/` (Nov 27) has two addresses in the sitemap: its project page, and the app itself at
  `/Airflow-Lab/app/`.
- `/weather/` (Dec 1): LocalCast's public forecast. LocalCast is James's private app (its repository isn't
  public, so the hub links only the page); it publishes the page onto the `weather` repository's `gh-pages`,
  replacing it with one new commit every 15 minutes or so. Edit the page in LocalCast (`publish.py`, `web/`),
  not there. Its sitemap date comes from that branch (`SOURCES` takes a branch). Describe it without a city,
  building or site name; the page names the site James chose to show.
- `/blog/` (Dec 12): CUPPS.LOG, James's blog, published from the `blog` repository (Jekyll; its own CLAUDE.md
  has the details, and its posts go up only with James's OK). The hub links it in a BLOG section (after ABOUT;
  the script swaps in the three newest posts from `/blog/feed.xml`, the HTML list is the no-script fallback) and
  a `BLOG` command. Posts are listed in the blog's own `/blog/sitemap.xml`, which `robots.txt` names; this
  sitemap has only `/blog/` (date from the blog's `_posts/`, through `SOURCES`). The blog pings IndexNow itself.
- Visit counts: every page of the site, these folders and the other repositories' pages alike, ends with the
  Cloudflare Web Analytics beacon (one token for all of `jamesccupps.github.io`; the dashboard splits it by path).
  A new page gets the same snippet just before `</body>`. A page with a Content-Security-Policy needs
  `https://static.cloudflareinsights.com` in `script-src` and `https://cloudflareinsights.com` in `connect-src`.
  `/weather/` doesn't have it yet: LocalCast writes that page, so it goes in there.
- `404.html` (`noindex`), `og.png` (the hub's social image), `favicon.ico`, `fonts/` (with its OFL license),
  `robots.txt`, `sitemap.xml`.
- `README.md` (Dec 13): what the repository holds, for people who land on it on GitHub. Keep it in step when folders
  come or go. Like this file, it is published only as a plain `.md` file that `robots.txt` keeps out of search.
- `6f4669f95049414a71045ac20c1d6046.txt`: the IndexNow key. Public by design; it must stay at the root.
- Published from `main` by GitHub Pages with Jekyll, so nothing starting with `.` or `_` is published (`.github/`
  isn't, which is intended). This file is published as a plain file at `/CLAUDE.md`, like any file without
  front matter; `robots.txt` keeps `.md` files out of search.

## Search

- Every page keeps: a `<title>` of 60 characters or less, a meta description of 160 or less, a canonical link,
  `og:*` tags with an image, and JSON-LD. James is described as a facilities director: no employer, city or state.
  `/EightFold/` has only a `<title>` so far (Nov 23); the rest of that list is to add in its own repository.
- `sitemap.xml` lists every page of the site (blog posts aside: `/blog/sitemap.xml` has those), including the pages other repositories publish (31 addresses on
  Dec 1, with `/weather/`). Add a new page there when it goes up. `robots.txt` points to it and keeps raw `.md` files and Slate's apt
  repository out of search.
- `<lastmod>` dates are kept by `.github/workflows/sitemap-dates.yml`, daily at 10:37 UTC (GitHub sometimes starts
  it hours late). `.github/scripts/sitemap_dates.py` finds the newest commit to each page's source and moves the date
  forward only; if one moved, the job commits and asks Pages to rebuild. Run it by hand from Actions → Sitemap dates;
  `python .github/scripts/sitemap_dates.py --check` reports without changing anything. A page whose source isn't
  where the script looks (this repository's folder, or another repository's `site/index.html` or `index.html`)
  needs an entry in its `SOURCES`, or the job warns and leaves that date alone.
- `.github/workflows/indexnow.yml` runs after each Pages build and tells Bing (and the other IndexNow engines) the
  site changed. A failed ping is a warning, never a failed build.
- The sitemap is submitted to Google Search Console and Bing Webmaster Tools (James's accounts, in his browser).
  Search Console lists `/sitemap.xml` (last submitted Dec 7) and `/blog/sitemap.xml` (Dec 13), both at "Couldn't
  fetch" with no "Last read" date. Google does fetch the file (URL inspection's live test says it's available), so
  that's the report lagging: resubmitting, or submitting it as `/sitemap.xml?v=2` (Nov 23), changed nothing. Bing has
  both (the blog's since Dec 13) and reads the main one without errors.
- `/UnifiStockWatcher/` has never been crawled by Google, despite weeks of indexing requests, while Protect Panes'
  page (same template, same launch day, same hub section) is indexed. `/UnifiStockWatcher/how-it-works/` (Nov 23)
  is the test: if Google crawls it, the front page's URL is stuck; if not, Google is skipping that site.
