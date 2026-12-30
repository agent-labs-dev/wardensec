# Frozen pre-consolidation walkers for the differential test. Uses the real verifier and fetcher.
wd_chain() {
  wd_n=$wd_rs
  while [ "$wd_n" -lt "$1" ]; do
    wd_m=$((wd_n + 1)) && wd_r=$wd_w/root-$wd_m.txt
    wd_get "root/$wd_m.txt" "root-$wd_m.txt" || wd_die ROOT_FETCH "The file for root $wd_m could not be fetched." "" "$(wd_again fetch)"
    wd_root_ok "$wd_r" "$wd_m"
    awk 'NR == FNR { if ($1 == "distrust" || $1 == "retire") need[$0] = 1; next } { delete need[$0] }
      END { for (l in need) exit 1 }' "$wd_w/root-$wd_n.txt" "$wd_r" ||
      wd_die ROOT_DISTRUST_DROPPED "Root $wd_m drops a distrust or retire line that the root before it carried." "" "$(wd_again ROOT)"
    wd_count wardensec-root-v1 root "$wd_w/root-$wd_n.txt" "root/$wd_m.txt" "$wd_r" "$wd_r" root
    wd_need "$wd_w/root-$wd_n.txt" root ROOT_UNSIGNED_BY_PREVIOUS "Root $wd_m is not signed by enough keys of the root before it."
    wd_count wardensec-root-v1 root "$wd_r" "root/$wd_m.txt" "$wd_r" "$wd_r" root
    wd_need "$wd_r" root ROOT_UNSIGNED_BY_ITSELF "Root $wd_m is not signed by enough of its own keys."
    wd_n=$wd_m
  done
}
wd_keep_roots() {
  rm -rf "$wd_w/rk" && mkdir -p "$wd_w/rk/root"
  wd_ra=1
  while [ "$wd_ra" -lt "$wd_x_root" ]; do
    wd_rb=$((wd_ra + 1))
    wd_rf=$wd_w/root-$wd_rb.txt
    [ -f "$wd_rf" ] && [ -f "$wd_w/root-$wd_ra.txt" ] || wd_damaged
    wd_count wardensec-root-v1 root "$wd_w/root-$wd_ra.txt" "root/$wd_rb.txt" "$wd_rf" "$wd_rf" root
    wd_need "$wd_w/root-$wd_ra.txt" root ROOT_UNSIGNED_BY_PREVIOUS "Root $wd_rb is not signed by enough keys of the root before it."
    wd_keep_sigs "$wd_w/rk/root" "$wd_rb.txt"
    wd_count wardensec-root-v1 root "$wd_rf" "root/$wd_rb.txt" "$wd_rf" "$wd_rf" root
    wd_need "$wd_rf" root ROOT_UNSIGNED_BY_ITSELF "Root $wd_rb is not signed by enough of its own keys."
    wd_keep_sigs "$wd_w/rk/root" "$wd_rb.txt"
    cp "$wd_rf" "$wd_w/rk/root/$wd_rb.txt"
    wd_ra=$wd_rb
  done
}
