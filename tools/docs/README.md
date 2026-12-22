# Maintaining the mir4ge site

Run `make docs` and `make docs-check` from the repository root with Python 3
and Pandoc 3.8.2.1 installed. Both commands work offline. Generated HTML, CSV and ZIP
files stay out of Git. Only the hand-written index is tracked as HTML in
`docs/`.

## Editing the site

- Update the root README between the Directives and Development headings.
  Keep one third-level heading per directive and one list item per variable.
- Edit the two nginx includes in `conf/` and the two sample configurations in
  `examples/`. To add an example, update the explicit list in `tools/build-docs`.
  Only use files intended for publication.
- Edit the introductory guide in `tools/docs/overview.html` and the template
  in `tools/docs/layout.html`. The header and footer come from `docs/index.html`.
- Preview `docs/` with a server that supports byte ranges for MP3 seeking.
  Check both the root URL and the project subpath. The replay shows one
  Docker run. Changing its audio requires adjusting the captions and timeline
  in `docs/replay.js`.

The generator checks names against the C registration tables. It cannot
verify how directives behave. If their registration format changes, update
the parser. The site check verifies the public file list and local links.
When adding an asset, also review the list in `tools/docs/check-site.py`.
Never put credentials, raw production logs or site-specific decoys in `docs/`.

## Tool guides

The reference adds a guide when the corresponding Python tool is present.
Edit `tests/efficacy/README.md` for the efficacy benchmark. The exporter
guide combines the introduction and troubleshooting table from
`contrib/prometheus/README.md` with `tools/docs/prometheus.md`.
Keep the first heading of each README as the title. Check PromQL against
a local exporter when metric names change. Pages only serves static examples.
It never connects to a monitoring endpoint.

## Benchmarks

The page template is `tools/docs/benchmarks.html`. Edit the styles and
controls in `docs/benchmarks.css` and `docs/benchmarks.js`. The generator
in `tools/docs/benchmarks.py` checks the two recorded datasets, calculates
the tables and charts, exports the CSV and builds a ZIP from a fixed file
list. Neither the site nor the Pages workflow runs the workload.

Keep each release's harness, image digest and raw results together in
`tools/docs/bench/<tag>/`. Follow its README to repeat the measurements.
Keep the original results intact. Review a new dataset before publishing
it, including the host details, workload, response counts, timing checks
and test limitations. Update the versioned download paths in the generator,
template, public file list and ignore rules together. Check the README and
home page against the new results. Preview all four comparisons and print
the page to check the full report.

## GitHub Pages

Enable GitHub Actions under Settings → Pages before merging the site.
Restrict the github-pages environment to the main branch. The Pages
workflow builds on relevant pull requests with read-only repository access.
It uploads and deploys the built site only on main, after changes to the site
or its inputs. To republish, run the Pages workflow manually on main.

The reference follows main, including updates before a release tag. The
Pages workflow has no image or release publishing steps. The separate
ci workflow also runs on pushes to main and may republish the edge image.
