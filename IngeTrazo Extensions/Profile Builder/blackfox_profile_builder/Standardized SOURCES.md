# Documented standardized profile geometry

This collection contains independently generated section outlines in millimetres. Nominal designations and the standard/source are retained; true circular arcs are used for round sections and fillets wherever the dimensional data permits. Geometry is for CAD modelling, not a certified structural-property database. AISC nominal HSS wall sizes differ from design thickness; taper and corner radii are approximated when not specified. Timber labels can be nominal inch sizes; geometry uses actual dressed sizes from the cited table. No manufacturer's proprietary profiles are included in this new collection.

| Collection | Dimensional source and attribution |
|---|---|
| AISC 16 (2023) | [AISC Shapes Database v16.0](https://www.aisc.org/aisc/publications/steel-construction-manual/shapes-database-v160/); [Chris McComb structural-shapes](https://github.com/cmccomb/structural-shapes/blob/main/data/README.md), MIT, cross-checked against [steel-design numeric data](https://github.com/steelapp/steel-design/blob/main/data/aisc-shapes-database-v160-2.csv). |
| UK BS sections | [Koyda Ltd steel section tables](https://www.koyda.com/steel-section-tables/), CC BY 4.0, downloaded 2026-12-22. Numeric dimensions transformed into new geometry. [CC BY 4.0 legal code](https://creativecommons.org/licenses/by/4.0/legalcode). Individual standard references retained. |
| ASME B36.10M/B36.19M (2004) | [Caleb Bell, fluids, piping tables](https://github.com/CalebBell/fluids/blob/master/fluids/piping.py), MIT. Numeric schedule data transformed into new annular geometry; coincident schedules combined. |
| US lumber | [NIST DOC PS 20-25](https://www.nist.gov/document/ps-20-25-final), Table 3 minimum dressed dimensions, dry and green. Numeric standard dimensions only. |
| Nordic glulam | [Swedish Wood Glulam Handbook Vol. 2 (2024), Table 1.5](https://www.swedishwood.com/siteassets/5-publikationer/pdfer/glulamhandbook2-240508.pdf), EN 14080 stock nominal dimensions; numeric dimensions only. |
| Japanese JIS G 3192 | [Edgar J. Robles, quetzal, ShpstData.py](https://github.com/EdgarJRobles/quetzal/blob/master/ShpstData.py), LGPL-3.0-or-later. Numeric section dimensions transformed into original outlines; five inconsistent rows excluded. |
| GOST R 57837-2017 | [Standard reference](https://protect.gost.ru/gost/details/1704b572-217b-4e69-83e7-37f4d7e3b771); [DviMet published numeric table](https://www.dvimet.ru/sparavochnik/sortovoj-metalloprokat/gost-balka/gost-r-57837-2017). Dimensions only; no copied drawings. |

Original third-party license notices accompany this document. The existing European catalog retains its existing Steel Section Database license. Legacy libraries are kept separate from documented standards. Documentation of dimensions does not imply a specified strength grade, availability from a particular supplier, or compliance certification. Verify the applicable standard and manufacturer tolerances for engineering calculations.

Additional European standard dimensional series:

- Swedish Wood, [cross-sectional dimension tables](https://www.swedishwood.com/wood-facts/choosing-wood/wood-grades/) for sawn and planed timber, EN 1313-1 / EN 336 tolerances. Common Swedish stock dimensions, not a claim that EN 336 itself defines every size. Numeric dimensions independently modelled.
- EN 10055:1995 equal-flange tees: [BSI standard scope](https://knowledge.bsigroup.com/products/hot-rolled-steel-equal-flange-tees-with-radiused-root-and-toes-dimensions-and-tolerances-on-shape-and-dimensions), [All Steels Trading dimensional reference](https://www.allsteelstrading.co.uk/files/mydocs/AST%20brochure%202022.pdf#page=108), [cross-checked dimensional table](https://www.build-your-vision.eu/eu-sections/equal-flange-tees.html). Numeric dimensions only.
- BS EN 10365:2017 universal bearing piles: [British Steel dimensional reference](https://britishsteel.co.uk/media/fvpf4ygw/british-steel-universal-bearing-piles-datasheet.pdf). Numeric standardized dimensions only, independently generated outlines.

- Aluminum Association standard extruded channels and symmetrical I-beams, 35 nominal dimensional shapes. [Kaiser Aluminum public technical datasheet](https://online.kaiseraluminum.com/depot/PublicProductInformation/Document/1006/Kaiser_Aluminum_Shapes_Soft_Alloy.pdf), Tables 13.3 and 13.4, reproducing Aluminum Standards and Data (2006). Only numeric dimensions used to generate original profiles. EN 755-9 defines manufacturing tolerance rather than a unique catalog of proprietary die shapes. Select appropriate aluminium density/material separately.


## Expanded GOST collection (December 2026)

5,235 validated geometry entries across 25 families. Numeric dimensions and reference areas/masses from the following publicly accessible standard tables, not copied drawings. Geometry regenerated independently. GOST R 57837-2017 was superseded on 1 December 2024; 123 matching sections have identical nominal dimensions in GOST 35087-2024 and are no longer duplicated.

**MetalGuide terms of use (checked 24 December 2026):** [MetalGuide's GOST catalog](https://metalguide.ru/sortament) identifies its tables as numeric values from the underlying standards. We used nominal dimensional values and reference areas/masses to generate new CAD outlines; we did not copy the site's drawings, text, layout or software. The pages inspected, including the site's [published privacy-policy draft](https://metalguide.ru/politika-konfidencialnosti), did not disclose an explicit licence or redistribution terms for the compiled tables. No permission or open-data licence for MetalGuide's compilation is claimed. The GPL licence covers BlackFox's original code and contributions, not third-party rights; the GOST standard references and MetalGuide attribution are retained below.

- GOST 35087-2024 I/H sections: https://protect.gost.ru/gost/details/63278470-4edb-4de1-88ca-2da45c12d7d4 ; https://metalguide.ru/sortament/dvutavr-gost-35087 ; https://meganorm.ru/mega_doc/norm_update_04112024/gost_gosudarstvennyj-standart/0/gost_35087-2024_mezhgosudarstvennyy_standart_dvutavry.html
- GOST 8240-97 hot rolled channels: https://metalguide.ru/sortament/shveller-u ; https://metalguide.ru/sortament/shveller-p ; https://metalguide.ru/sortament/shveller-e-l-s ; https://www.dvimet.ru/sparavochnik/sortovoj-metalloprokat/shveller-gosty/gost-8240-97.html
- GOST 8509-93 and 8510-86 angles: https://metalguide.ru/sortament/ugolok-ravnopolochnyj ; https://metalguide.ru/sortament/ugolok-neravnopolochnyj
- GOST 8278-83 and 8281-80 cold-formed channels: https://metalguide.ru/sortament/shveller-gnutyj ; https://metalguide.ru/sortament/shveller-gnutyj-neravnopolochnyj
- GOST 19771-93 and 19772-93 cold-formed angles: https://metalguide.ru/sortament/ugolok-gnutyj-ravnopolochnyj ; https://metalguide.ru/sortament/ugolok-gnutyj-neravnopolochnyj
- GOST 13229-78 Z sections: https://metalguide.ru/sortament/profil-z-gnutyj
- GOST 30245-2003 hollow sections: https://metalguide.ru/sortament/truba-profilnaya-kvadratnaya ; https://metalguide.ru/sortament/truba-profilnaya-pryamougolnaya ; https://meganorm.ru/Data2/1/4294814/4294814553.htm
- GOST 10704-91 welded and GOST 8732-2025 seamless pipes: https://metalguide.ru/sortament/truba-elektrosvarnaya ; https://metalguide.ru/sortament/truba-besshovnaya ; https://meganorm.ru/Data2/1/4294852/4294852689.htm
- GOST 2590-2006 round, 2591-2006 square and 103-2006 flat bars: https://metalguide.ru/sortament/krug ; https://metalguide.ru/sortament/kvadrat ; https://metalguide.ru/sortament/polosa

Nominal radii and slope are CAD approximations where the standard gives a tolerance. 19 inconsistent reference-dimension/area rows excluded during generation; any failed native geometry rows are excluded as well. Steel grades, section tolerances, material selection, and engineering calculations must be verified against the relevant specification and actual stock.
