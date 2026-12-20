# Maintaining the mir4ge site

Run `make docs` and `make docs-check` from the repository root with Python 3
and Pandoc 3.8.2.1 installed. Both commands work offline. The generated
`docs/configuration.html` stays out of Git.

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

## GitHub Pages

Enable GitHub Actions under Settings → Pages before merging the site.
Restrict the github-pages environment to the main branch. The Pages
workflow builds on relevant pull requests with read-only repository access.
It uploads and deploys the built site only on main, after changes to the site
or its inputs. To republish, run the Pages workflow manually on main.

The reference follows main, including updates before a release tag. The
Pages workflow has no image or release publishing steps. The separate
ci workflow also runs on pushes to main and may republish the edge image.
