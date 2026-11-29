/*
 * Copyright (c) 2023 Red Hat.
 *
 * Test helper program for exercising libpcp label parsing.
 */

#include <ctype.h>
#include <pcp/pmapi.h>

/* libpcp internal routines used by this test code */
PCP_CALL extern int __pmAddLabels(pmLabelSet **, const char *, int);
PCP_CALL extern int __pmParseLabelSet(const char *, int, int, pmLabelSet **);

static pmLongOptions longopts[] = {
    PMOPT_DEBUG,
    PMOPT_HELP,
    PMAPI_OPTIONS_END
};

static pmOptions opts = {
    .short_options = "D:?",
    .long_options = longopts,
    .short_usage = "[options] json|-",
};

static void
print_labels(pmLabelSet *lsp)
{
    int		i;

    printf("Parsed %s labels (len=%d) with %d labels:\n", lsp->json, lsp->jsonlen, lsp->nlabels);
    for (i = 0; i < lsp->nlabels; i++) {
	pmLabel *lp = &lsp->labels[i];
	printf("[%d] %.*s=%.*s\n", i, lp->namelen, lsp->json+lp->name, lp->valuelen, lsp->json+lp->value);
    }
}

/*
 * json is read from stdin into a buffer of exactly the length read,
 * so it may hold NUL bytes and any read past the end can be seen
 */
static int
parse_stdin(void)
{
    char	*buf, *json;
    size_t	len;
    int		sts;
    pmLabelSet	*set = NULL;

    /* one byte more than the limit, to see if the input is too long */
    if ((buf = malloc(PM_MAXLABELJSONLEN + 1)) == NULL) {
	fprintf(stderr, "malloc failed\n");
	return 1;
    }
    len = fread(buf, 1, PM_MAXLABELJSONLEN + 1, stdin);
    if (ferror(stdin) || len > PM_MAXLABELJSONLEN) {
	fprintf(stderr, "%s\n", ferror(stdin) ? "Read error on stdin" :
		"Input exceeds labelset maximum");
	free(buf);
	return 1;
    }
    /* exact size copy, so a read past the end is seen by valgrind/ASan */
    if ((json = malloc(len ? len : 1)) == NULL) {
	fprintf(stderr, "malloc(%zu) failed\n", len);
	free(buf);
	return 1;
    }
    memcpy(json, buf, len);
    free(buf);
    printf("Parser input: %zu bytes from stdin\n", len);
    fflush(stdout);
    if ((sts = __pmParseLabelSet(json, (int)len, 0, &set)) < 0) {
	fprintf(stderr, "__pmParseLabelSet failed: %s\n", pmErrStr(sts));
	sts = 1;
    } else {
	print_labels(set);
	pmFreeLabelSets(set, 1);
	sts = 0;
    }
    free(json);
    return sts;
}

int
main(int argc, char **argv)
{
    int		c;
    int		sts;
    int		nsets;
    char	json[PM_MAXLABELJSONLEN] = {0};
    size_t	jsonlen = 0;
    pmLabelSet	*lsp;
    pmLabelSet	*sets = NULL;

    pmSetProgname(argv[0]);

    while ((c = pmGetOptions(argc, argv, &opts)) != EOF) {
	switch (c) {
	    default:
		opts.errors++;
		break;
	}
    }

    if (opts.optind == argc - 1 && strcmp(argv[opts.optind], "-") == 0)
	return parse_stdin();

    for (c = opts.optind; c <= argc - opts.optind; c++) {
	if (jsonlen + strlen(argv[c]) + 2 >= sizeof(json)) {
	    fprintf(stderr, "Command line exceeds labelset maximum\n");
	    exit(1);
	}
	if (c == opts.optind) {
	    pmstrncpy(json, PM_MAXLABELJSONLEN, argv[c]);
	} else {
	    pmstrncat(json, PM_MAXLABELJSONLEN, " ");
	    pmstrncat(json, PM_MAXLABELJSONLEN, argv[c]);
	}
    }

    printf("Parser input: %s\n", json);
    if ((sts = nsets = __pmAddLabels(&sets, json, 0)) < 0) {
        fprintf(stderr, "__pmAddLabels failed: %s\n", pmErrStr(sts));
	sts = 1;
    } else {
	lsp = &sets[0];
	print_labels(lsp);
	pmFreeLabelSets(sets, 1);
	sts = 0;
    }

    return sts;
}
