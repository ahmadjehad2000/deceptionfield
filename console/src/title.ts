import { useEffect } from "react";

// The browser tab says which page this is and whose console: "Incidents · Northwind Security".
let product = "deceptionfield";
let page = "";

const render = () => {
  document.title = page ? `${page} · ${product}` : product;
};

/** The product's (or the provider's) name, set when the branding arrives. */
export function setProduct(name: string) {
  product = name;
  render();
}

/** Names the page in the tab while the component is mounted. An empty title leaves only the product's name. */
export function usePageTitle(title: string) {
  useEffect(() => {
    page = title;
    render();
    return () => {
      page = "";
      render();
    };
  }, [title]);
}
