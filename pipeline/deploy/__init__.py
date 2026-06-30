"""Stage 2 deployment helpers.

On ``main`` this package currently holds only the corpus -> Dockerfile generator
([`dockerfile_builder`][pipeline.deploy.dockerfile_builder]). The full Deployment Agent
(`deployment.py`, `heat_writer.py`, `vuln_mapper.py`) lives on the `ryan-dev` branch and merges
in alongside this module.
"""
