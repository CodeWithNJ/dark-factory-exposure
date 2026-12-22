"""Stage 3 planner entrypoint (initial baseline delegating to reference until optimiser policy promotion)."""


def plan(day, slots, deployments, releases, advisories, exposures, yanked, frozen, version_key, release_reqs=None):
    from domain import reference
    return reference(day, slots, deployments, releases, advisories, exposures,
                     yanked, frozen, version_key, release_reqs)
