# Test coverage

Percentages are in this order: LINES / FUNCTIONS

This is not included in the analysis/comparison with other solutions but it
worked without any hassle, so I included it all the same.
PostgreSQL:  76.8%    85.8%

Why different results with Apache?
Because it depends essentially. There is pytest in the official Apache Httpd
repo, and then another project (httpd-tests) which covers more or less the
entire project.
Why different percentages with httpd-tests? Becase it depends on what modules
are available at runtime. Modules can be loaded and unloaded without recompiling
the software, so you only know what you will run at runtime and cannot know
at compile time.
The two coverages are respectively:
- by enabling whatever I could without httpd crashing (38.5%)
- by using the default oob configuration given by my package manager (pacman, 54.2%)
I also included the coverage obtained by pytest

with httpd-test:
apache:      38.5%    45.2%
apache:      54.2%    67.9%
with pytest:
apache:      42.2%    55.9%

For these, I was able to recompile the software with the necessary flags
to use gcov and then extrapolate the results manually.

lighttpd:    50.4%    68.0%
memcached:   77.2%    88.9%
nginx:       76.8%    89.2%

We found these two on their github actions in their logs.
Redis:       76.3%    81.4%    From github actions
Bind:        83.0%    90.3%  https://gitlab.isc.org/isc-projects/bind9
